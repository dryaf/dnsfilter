package lib

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dryaf/dnsfilter/internal/policy"
)

// DashboardConfig limits the private, in-memory view of a DNS peer.
type DashboardConfig struct {
	Enabled         bool          `yaml:"enabled"`
	ListenAddr      string        `yaml:"listen_addr"`
	AllowedClients  []string      `yaml:"allowed_clients"`
	HistorySize     int           `yaml:"history_size"`
	HistoryTTL      time.Duration `yaml:"history_ttl"`
	MaxClients      int           `yaml:"max_clients"`
	ClientIdleTTL   time.Duration `yaml:"client_idle_ttl"`
	Admin           AdminConfig   `yaml:"admin"`
	clients, admins []netip.Prefix
}

// AdminConfig identifies a separate TLS-only listener and its operator files.
type AdminConfig struct {
	Enabled          bool     `yaml:"enabled"`
	AllowedClients   []string `yaml:"allowed_clients"`
	ListenAddr       string   `yaml:"listen_addr"`
	Origin           string   `yaml:"origin"`
	PasswordHashFile string   `yaml:"password_hash_file"`
	TLSCertFile      string   `yaml:"tls_cert_file"`
	TLSKeyFile       string   `yaml:"tls_key_file"`
}

func dashboardDefaults() DashboardConfig {
	return DashboardConfig{HistorySize: 50, HistoryTTL: 15 * time.Minute, MaxClients: 256, ClientIdleTTL: 24 * time.Hour}
}

func prefixes(values []string) ([]netip.Prefix, error) {
	var result []netip.Prefix
	for _, s := range values {
		p, err := netip.ParsePrefix(s)
		if err != nil || p.Addr().Is4In6() {
			return nil, fmt.Errorf("invalid CIDR %q", s)
		}
		if p != p.Masked() {
			return nil, fmt.Errorf("%q has host bits set. Use %s for the network or %s/%d for one device", s, p.Masked(), p.Addr(), p.Addr().BitLen())
		}
		result = append(result, p)
	}
	return result, nil
}

func validateBind(address string, others ...string) error {
	ap, err := netip.ParseAddrPort(address)
	ip := ap.Addr()
	if err != nil || ap.Port() == 0 || ap.String() != address || ip.Zone() != "" || ip.Is4In6() || (!ip.IsPrivate() && !ip.IsLoopback()) {
		return errors.New("web listener requires a canonical private or loopback IP and nonzero port")
	}
	for _, other := range others {
		host, port, err := net.SplitHostPort(other)
		if err != nil {
			continue
		}
		n, _ := strconv.Atoi(port)
		addr, _ := netip.ParseAddr(host)
		if n == int(ap.Port()) && (host == "" || addr.IsUnspecified() || addr.Unmap() == ip) {
			return fmt.Errorf("web listener conflicts with %s", other)
		}
	}
	return nil
}

func (c *Config) validateDashboard() error {
	d := &c.Dashboard
	var err error
	if d.clients, err = prefixes(d.AllowedClients); err != nil {
		return fmt.Errorf("allowed_clients: %w", err)
	}
	if d.admins, err = prefixes(d.Admin.AllowedClients); err != nil {
		return fmt.Errorf("admin.allowed_clients: %w", err)
	}
	if !d.Enabled && d.Admin.Enabled {
		return errors.New("admin requires dashboard.enabled")
	}
	if !d.Enabled {
		return nil
	}
	if err := d.validateLimits(); err != nil {
		return err
	}
	if err := validateBind(d.ListenAddr, c.ListenAddr, c.MetricsAddr); err != nil {
		return err
	}
	if !d.Admin.Enabled {
		return nil
	}
	if !c.Database.Enabled || len(d.admins) == 0 {
		return errors.New("admin requires database.enabled and explicit admin.allowed_clients")
	}
	if err := validateBind(d.Admin.ListenAddr, c.ListenAddr, c.MetricsAddr, d.ListenAddr); err != nil {
		return err
	}
	if err := d.Admin.validate(); err != nil {
		return err
	}
	return c.validateAdminAccess()
}

func (c *Config) validateAdminAccess() error {
	d := &c.Dashboard
	for _, admin := range d.admins {
		if !admin.IsSingleIP() {
			slog.Warn("dashboard.admin.allowed_clients includes a network. Use /32 or /128 to restrict sign-in to one device")
			break
		}
	}
	// Overlapping CIDRs nest. Test the narrowest grant against the third
	// list, including the listener address family and an explicit empty list.
	bind := netip.MustParseAddrPort(d.Admin.ListenAddr)
	for _, admin := range d.admins {
		if bind.Addr().BitLen() != admin.Addr().BitLen() {
			continue
		}
		for _, dns := range c.clientNetworks {
			if !dns.Overlaps(admin) {
				continue
			}
			grant := admin
			if dns.Bits() > admin.Bits() {
				grant = dns
			}
			if d.AllowedClients == nil {
				return nil
			}
			for _, dashboard := range d.clients {
				if dashboard.Overlaps(grant) {
					return nil
				}
			}
		}
	}
	return errors.New("no administrator can sign in. Check the DNS, dashboard and admin allowed_clients ranges and admin listener address family")
}

func (a AdminConfig) validate() error {
	origin, err := url.Parse(a.Origin)
	if err != nil || origin.Scheme != "https" || origin.User != nil || a.Origin != "https://"+origin.Host {
		return errors.New("admin.origin must be an HTTPS origin without path or credentials")
	}
	hostname, err := policy.Canonical(origin.Hostname())
	_, port, _ := net.SplitHostPort(a.ListenAddr)
	host := net.JoinHostPort(hostname, port)
	if port == "443" {
		host = hostname
	}
	if err != nil || host != origin.Host || port == "80" {
		return errors.New("admin.origin requires a DNS hostname matching the HTTPS port (never port 80)")
	}
	for _, path := range []string{a.TLSCertFile, a.TLSKeyFile, a.PasswordHashFile} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsRune(path, 0) {
			return errors.New("admin requires clean absolute TLS certificate, key and password hash file paths")
		}
	}
	return nil
}

func containsIP(networks []netip.Prefix, addr netip.Addr) bool {
	for _, n := range networks {
		if n.Contains(addr) {
			return true
		}
	}
	return false
}

func (c *Config) dashboardAllowed(addr netip.Addr) bool {
	d := &c.Dashboard
	if !d.Enabled || !addr.IsValid() || (d.AllowedClients != nil && !containsIP(d.clients, addr)) {
		return false
	}
	return containsIP(c.clientNetworks, addr)
}

func (d DashboardConfig) validateLimits() error {
	if d.HistorySize < 1 || d.HistorySize > 50 || d.MaxClients < 1 || d.MaxClients > 256 || d.HistoryTTL <= 0 || d.HistoryTTL > 15*time.Minute || d.ClientIdleTTL <= 0 || d.ClientIdleTTL > 24*time.Hour {
		return errors.New("dashboard limits must be positive and at most 50 events, 256 clients, 15m history and 24h idle")
	}
	return nil
}
