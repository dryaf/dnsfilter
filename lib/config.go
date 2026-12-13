package lib

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"go.yaml.in/yaml/v3"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
)

// DatabaseConfig enables local state without changing the DNS lookup path.
type DatabaseConfig struct {
	FlushInterval   time.Duration     `yaml:"flush_interval"`
	Retention       storage.Retention `yaml:"retention"`
	Enabled         bool              `yaml:"enabled"`
	Path            string            `yaml:"path"`
	CleanupInterval time.Duration     `yaml:"cleanup_interval"`
}

func (c DatabaseConfig) validate() error {
	// A programmatically constructed legacy config may omit both fields.
	if c.Retention != (storage.Retention{}) || c.FlushInterval != 0 {
		if c.FlushInterval <= 0 {
			return errors.New("database.flush_interval must be positive")
		}
		if err := c.Retention.Validate(); err != nil {
			return err
		}
	}
	if c.Enabled || c.Path != "" {
		if !filepath.IsAbs(c.Path) || filepath.Clean(c.Path) != c.Path || c.Path == "/" || strings.ContainsRune(c.Path, 0) {
			return errors.New("database.path must be a clean absolute file path")
		}
	}
	if c.CleanupInterval < 0 || (c.Enabled && c.CleanupInterval == 0) {
		return errors.New("database.cleanup_interval must be positive")
	}
	return nil
}

// Config contains the DNS service settings and named upstream resolvers.
type Config struct {
	Profiles       ProfilesConfig   `yaml:"profiles"`
	Dashboard      DashboardConfig  `yaml:"dashboard"`
	Statistics     StatisticsConfig `yaml:"statistics"`
	Blocklists     policy.Config    `yaml:"blocklists"`
	Database       DatabaseConfig   `yaml:"database"`
	ListenAddr     string           `yaml:"listen_addr"`
	MetricsAddr    string           `yaml:"metrics_addr"`
	RequestTimeout time.Duration    `yaml:"request_timeout"`
	CacheSize      int              `yaml:"cache_size"`
	AllowedClients []string         `yaml:"allowed_clients"`
	clientNetworks []netip.Prefix

	FilterMalware bool `yaml:"filter_malware"`
	FilterPorn    bool `yaml:"filter_porn"`
	FilterAds     bool `yaml:"filter_ads"`

	Resolvers map[string]*Resolver `yaml:",inline"`
	Whitelist []string             `yaml:"whitelist"`
}

// ConfigFromFile parses one YAML configuration with the service defaults.
func ConfigFromFile(path string) (*Config, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- The operator selects this file with -configFile.
	if err != nil {
		return nil, fmt.Errorf("error reading config file: %w", err)
	}

	c := &Config{Dashboard: dashboardDefaults(), Blocklists: policy.Defaults(), Database: DatabaseConfig{
		Path:            "/var/lib/dnsfilter/dnsfilter.db",
		CleanupInterval: time.Hour,
		FlushInterval:   5 * time.Second,
		Retention:       storage.DefaultRetention(),
	}}
	if err := checkConfigDocument(data); err != nil {
		return nil, err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	err = decoder.Decode(c)
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling config: %w", err)
	}

	return c, nil
}

// Validate checks the service settings and prepares client networks and DNS names.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config is required")
	}
	c.Blocklists = c.Blocklists.WithDefaults()
	if err := c.Blocklists.Validate(c.Database.Enabled); err != nil {
		return err
	}
	if err := c.validateStorage(); err != nil {
		return err
	}
	if err := validateListenAddress(c.ListenAddr); err != nil {
		return fmt.Errorf("invalid listen_addr: %w", err)
	}
	if c.MetricsAddr != "" {
		if err := validateListenAddress(c.MetricsAddr); err != nil {
			return fmt.Errorf("invalid metrics_addr: %w", err)
		}
	}
	if c.RequestTimeout < 0 {
		return errors.New("request_timeout must be positive or zero for the default")
	}
	if c.CacheSize < 0 {
		return errors.New("cache_size must be positive or zero for the default")
	}
	if err := c.validateResolvers(); err != nil {
		return err
	}
	if err := c.validateAccess(); err != nil {
		return err
	}
	// DNS name comparisons are case-insensitive; keep the client's wire name
	// intact and canonicalize only the lookup keys.
	for i, domain := range c.Whitelist {
		if _, valid := dns.IsDomainName(domain); domain == "" || !valid {
			return fmt.Errorf("invalid whitelist domain %q", domain)
		}
		c.Whitelist[i] = dns.CanonicalName(domain)
	}
	return nil
}

func (c *Config) validateAccess() error {
	networks, err := prefixes(c.AllowedClients)
	if err != nil {
		return fmt.Errorf("allowed_clients: %w", err)
	}
	c.clientNetworks = networks
	if err := c.validateDashboard(); err != nil {
		return fmt.Errorf("invalid dashboard: %w", err)
	}
	return nil
}

func (c *Config) validateStorage() error {
	if c.Profiles.Enabled && !c.Database.Enabled {
		return errors.New("profiles require database.enabled")
	}
	if c.Statistics.enabled() && !c.Database.Enabled {
		return errors.New("statistics collection requires database.enabled")
	}
	return c.Database.validate()
}

func (c *Config) validateResolvers() error {
	primary := resolverForRole[c.defaultPrimary()]
	required := []string{primary}
	if c.FilterAds && c.Blocklists.Mode != "local" {
		required = append(required, "resolver_anti_ads")
	}
	if len(c.Whitelist) != 0 {
		required = append(required, "resolver_unfiltered")
	}
	for _, name := range required {
		if c.Resolvers[name] == nil {
			return fmt.Errorf("required resolver %s is missing or null", name)
		}
	}
	for name, resolver := range c.Resolvers {
		if resolver == nil {
			return fmt.Errorf("resolver %s must not be null", name)
		}
		if err := resolver.LoadAndValidate(false); err != nil {
			return fmt.Errorf("resolver %s failed validation: %w", name, err)
		}
	}
	return nil
}

func validateListenAddress(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host != "" {
		if _, err := netip.ParseAddr(host); err != nil {
			return fmt.Errorf("listener host must be an IP address: %w", err)
		}
	}
	// Port zero is useful for callers requesting an ephemeral listener.
	_, err = strconv.ParseUint(port, 10, 16)
	return err
}

func (c *Config) allowsClient(addr net.Addr) bool {
	ip := clientAddress(addr).WithZone("")
	return ip.IsLoopback() || containsIP(c.clientNetworks, ip)
}

func (c *Config) requestTimeout() time.Duration {
	if c.RequestTimeout == 0 {
		return 5 * time.Second
	}
	return c.RequestTimeout
}
