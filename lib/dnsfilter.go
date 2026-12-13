package lib

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync/atomic"

	"github.com/miekg/dns"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
)

// Proxy serves DNS until shutdown or a listener failure.
type Proxy interface {
	RunContext(context.Context) error
}

var _ Proxy = (*DNSFilter)(nil)

// DNSFilter owns the listeners, cache and optional policy and reporting state.
type DNSFilter struct {
	adminLeaf *x509.Certificate
	Config    *Config
	Cache     *DNSCache
	stats     *Stats
	manager   atomic.Pointer[policy.Manager]
	reporting accounting
	collector atomic.Pointer[collector]
	peers     atomic.Pointer[peerStore]
}

// NewDNSFilter validates the configuration and prepares a filter for RunContext.
func NewDNSFilter(configFile, listenAddr string) (*DNSFilter, error) {
	if configFile == "" {
		return nil, errors.New("config file path is required")
	}

	config, err := ConfigFromFile(configFile)
	if err != nil {
		return nil, fmt.Errorf("could not load config from file: %w", err)
	}

	// Override config if command line argument provided
	if listenAddr != "" {
		config.ListenAddr = listenAddr
	}
	if err = config.Validate(); err != nil {
		return nil, fmt.Errorf("could not validate config: %w", err)
	}

	// Keep local DNS available when a configured interface is absent.
	config.ListenAddr = checkAndFallbackIP(config.ListenAddr, "udp")
	if config.MetricsAddr != "" {
		config.MetricsAddr = checkAndFallbackIP(config.MetricsAddr, "tcp")
	}

	cacheSize := config.CacheSize
	if cacheSize == 0 {
		cacheSize = 10000
	}

	return &DNSFilter{
		Config: config,
		// Defaulting minimum cache TTL to 10 seconds for production safety
		Cache: NewDNSCache(cacheSize, 10),
		stats: &Stats{},
	}, nil
}

// LoadPolicy uses the same startup prerequisites for serving, offline edits and checks.
func (c *Config) LoadPolicy(ctx context.Context, store *storage.Store) (*policy.Manager, error) {
	settings := c.Blocklists.WithDefaults()
	if err := settings.Validate(true); err != nil {
		return nil, err
	}
	return policy.NewWithProfiles(ctx, store, settings, c.FilterAds && settings.Mode != "upstream", c.ProfileOptions())
}

func (p *DNSFilter) openPolicy(ctx context.Context, store *storage.Store) (*policy.Manager, *net.UnixListener, error) {
	manager, err := p.Config.LoadPolicy(ctx, store)
	if err != nil {
		return nil, nil, fmt.Errorf("load policy: %w", err)
	}
	admin, err := policy.Listen(p.Config.Database.Path)
	if err != nil {
		return nil, nil, fmt.Errorf("admin socket: %w", err)
	}
	return manager, admin, nil
}

// ResolveDomain is a convenience method for an IN A lookup.
func (p *DNSFilter) ResolveDomain(ctx context.Context, domain string, originalMsgID uint16, logger *slog.Logger) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	m.Id = originalMsgID
	return p.lookup(ctx, m, logger, false)
}
