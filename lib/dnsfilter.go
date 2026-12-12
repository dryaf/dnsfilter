package lib

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"go.yaml.in/yaml/v3"
	"golang.org/x/sync/errgroup"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
)

// Proxy is an interface that defines the behavior of the DNS filter service.
type Proxy interface {
	RunContext(context.Context) error
}

// Ensure DNSFilter implements the Proxy interface.
var _ Proxy = (*DNSFilter)(nil)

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

type Stats struct {
	RequestsTotal uint64 `json:"requests_total"`
	BlockedTotal  uint64 `json:"blocked_total"`
	ErrorsTotal   uint64 `json:"errors_total"`
	CacheHits     uint64 `json:"cache_hits"`
}

func (s *Stats) snapshot() Stats {
	return Stats{
		RequestsTotal: atomic.LoadUint64(&s.RequestsTotal),
		BlockedTotal:  atomic.LoadUint64(&s.BlockedTotal),
		ErrorsTotal:   atomic.LoadUint64(&s.ErrorsTotal),
		CacheHits:     atomic.LoadUint64(&s.CacheHits),
	}
}

func (p *DNSFilter) metricsHandler(store *storage.Store) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})
	if p.Config != nil && loopbackMetrics(p.Config.MetricsAddr) {
		mux.HandleFunc("GET /diagnostics", func(w http.ResponseWriter, r *http.Request) {
			if !loopbackMetrics(r.RemoteAddr) {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(p.runtimeReport(store))
		})
	}
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		result := struct {
			Stats
			DecisionMetrics
			Lists    *policy.ListMetrics `json:"blocklists,omitempty"`
			Database *storage.Metrics    `json:"database,omitempty"`
		}{Stats: p.stats.snapshot(), DecisionMetrics: p.reporting.metrics()}
		if m := p.manager.Load(); m != nil {
			lists := m.Metrics()
			result.Lists = &lists
		}
		if store != nil {
			sample := store.Metrics()
			result.Database = &sample
		}
		_ = json.NewEncoder(w).Encode(result)
	})
	return mux
}

// Keep UDP responses below the IPv6 minimum MTU after IP and UDP headers.
const maxUDPPayloadSize = 1232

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

	// SMART FALLBACK:
	// If the configured IP (e.g., 10.99.0.1) does not exist on this host,
	// fallback to localhost (127.0.0.1) to ensure the service still starts
	// and remains manageable.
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

// checkAndFallbackIP attempts to bind to the address. If the IP is not available
// (e.g. interface down or non-existent), it returns 127.0.0.1 with the original port.
func checkAndFallbackIP(addr string, network string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr // Let later validation handle format errors
	}

	if host == "" || host == "0.0.0.0" || host == "::" {
		return addr // Wildcards are always valid
	}

	// Try to bind. If it fails specifically because the address isn't available, fallback.
	// We use ListenPacket for UDP and Listen for TCP.
	var ln interface{ Close() error }

	if network == "udp" {
		ln, err = net.ListenPacket("udp", addr)
	} else {
		ln, err = net.Listen("tcp", addr)
	}

	if err == nil {
		ln.Close()
		return addr // Address is valid and available
	}

	// Check for "bind: cannot assign requested address" or similar OS errors
	// This usually happens when the IP belongs to an interface that doesn't exist.
	if strings.Contains(err.Error(), "assign requested address") || strings.Contains(err.Error(), "can't assign requested address") {
		fallback := "127.0.0.1:" + port
		slog.Warn("configured address not available on this host, falling back to localhost",
			"configured", addr,
			"fallback", fallback,
			"error", err)
		return fallback
	}

	// For other errors (e.g., "permission denied" or "address in use"),
	// we return the original address and let the main Run() fail naturally
	// so the user sees the real error.
	return addr
}

func (p *DNSFilter) Run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return p.RunContext(ctx)
}

// RunContext serves DNS until cancellation or a listener failure.
func (p *DNSFilter) RunContext(parent context.Context) (runErr error) {
	if parent.Err() != nil {
		return nil
	}
	slog.Info("dns_filter starting", "addr", p.Config.ListenAddr, "metrics", p.Config.MetricsAddr)

	// Bind every listener before serving. A failed bind must not leave a
	// partially running DNS service or a healthy-looking metrics endpoint.
	var lc net.ListenConfig
	tcp, err := lc.Listen(parent, "tcp", p.Config.ListenAddr)
	if err != nil {
		return fmt.Errorf("tcp listener failed: %w", err)
	}
	defer tcp.Close()
	udpAddr := p.Config.ListenAddr
	host, port, _ := net.SplitHostPort(udpAddr)
	if port == "0" {
		_, port, _ = net.SplitHostPort(tcp.Addr().String())
		udpAddr = net.JoinHostPort(host, port)
	}
	udp, err := lc.ListenPacket(parent, "udp", udpAddr)
	if err != nil {
		return fmt.Errorf("udp listener failed: %w", err)
	}
	defer udp.Close()

	var metricsListener net.Listener
	if p.Config.MetricsAddr != "" {
		metricsListener, err = lc.Listen(parent, "tcp", p.Config.MetricsAddr)
		if err != nil {
			return fmt.Errorf("metrics listener failed: %w", err)
		}
		defer metricsListener.Close()
	}

	web, dash, err := p.bindWeb(parent)
	if err != nil {
		return err
	}
	defer closeWeb(web)
	// No worker starts until every listener is bound and storage is ready.
	var store *storage.Store
	if err := p.Config.validateStorage(); err != nil {
		return err
	}
	if cfg := p.Config.Database; cfg.Enabled {
		store, err = storage.OpenWithRetention(parent, cfg.Path, cfg.Retention)
		if err != nil {
			return fmt.Errorf("open database: %w", err)
		}
		defer func() { runErr = errors.Join(runErr, store.Close()) }()
	}
	return p.serve(parent, tcp, udp, metricsListener, store, web, dash)
}

type dnsListener struct {
	name          string
	server        *dns.Server
	started, done chan struct{}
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

func (p *DNSFilter) serve(parent context.Context, tcp net.Listener, udp net.PacketConn, metricsListener net.Listener, store *storage.Store, web []webListener, dash *dashboard) error {
	var admin *net.UnixListener
	var manager *policy.Manager
	if store != nil {
		var err error
		manager, admin, err = p.openPolicy(parent, store)
		if err != nil {
			return err
		}
		defer func() { _ = admin.Close() }()
		p.manager.Store(manager)
		defer p.manager.Store(nil)
		stopCollector := p.startCollector(store)
		defer stopCollector()
	}
	var metricsServer *http.Server
	if metricsListener != nil {
		metricsServer = &http.Server{
			Handler:           p.metricsHandler(store),
			ErrorLog:          log.New(httpDiagnostics{}, "", 0),
			ReadHeaderTimeout: 5 * time.Second,
			WriteTimeout:      5 * time.Second,
			IdleTimeout:       30 * time.Second,
		}
	}

	g, ctx := errgroup.WithContext(parent)
	if dash != nil {
		dash.db = store
		p.peers.Store(dash.peers)
		defer p.peers.Store(nil)
		dash.start(g, ctx, web)
	}
	if p.Cache != nil {
		g.Go(func() error {
			p.Cache.cleanupLoop(ctx, time.Minute)
			return nil
		})
	}
	if store != nil {
		g.Go(func() error { return manager.Serve(ctx, admin) })
		g.Go(func() error { manager.Run(ctx, p.Config.Database.CleanupInterval); return nil })
		g.Go(func() error {
			store.Maintain(ctx, p.Config.Database.CleanupInterval)
			return nil
		})
	}
	timeout := p.Config.RequestTimeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		p.resolveRequest(ctx, w, r)
	})
	listeners := []dnsListener{
		{"udp", &dns.Server{PacketConn: udp, UDPSize: dns.DefaultMsgSize, ReadTimeout: timeout, WriteTimeout: timeout, Handler: handler}, make(chan struct{}), make(chan struct{})},
		{"tcp", &dns.Server{Listener: tcp, ReadTimeout: timeout, WriteTimeout: timeout, Handler: handler}, make(chan struct{}), make(chan struct{})},
	}
	for _, listener := range listeners {
		listener.server.NotifyStartedFunc = func() { close(listener.started) }
		g.Go(func() error {
			defer close(listener.done)
			if err := listener.server.ActivateAndServe(); err != nil {
				return fmt.Errorf("%s server failed: %w", listener.name, err)
			}
			return nil
		})
	}
	startMetrics(g, ctx, metricsServer, metricsListener, listeners)
	g.Go(func() error {
		<-ctx.Done()
		return shutdownServers(metricsServer, listeners)
	})
	return g.Wait()
}

func startMetrics(g *errgroup.Group, ctx context.Context, metricsServer *http.Server, metricsListener net.Listener, listeners []dnsListener) {
	if metricsServer != nil {
		g.Go(func() error {
			// Health checks become available only after both DNS servers start.
			for _, listener := range listeners {
				select {
				case <-listener.started:
				case <-ctx.Done():
					return nil
				}
			}
			if err := metricsServer.Serve(metricsListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("metrics server failed: %w", err)
			}
			return nil
		})
	}
}

func shutdownServers(metricsServer *http.Server, listeners []dnsListener) error {
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var shutdownErrors []error
	if metricsServer != nil {
		if err := metricsServer.Shutdown(shutdownCtx); err != nil {
			_ = metricsServer.Close()
			shutdownErrors = append(shutdownErrors, fmt.Errorf("metrics shutdown: %w", err))
		}
	}
	for _, listener := range listeners {
		// ShutdownContext must not race ahead of ActivateAndServe.
		select {
		case <-listener.started:
			if err := listener.server.ShutdownContext(shutdownCtx); err != nil {
				shutdownErrors = append(shutdownErrors, fmt.Errorf("%s shutdown: %w", listener.name, err))
			}
		case <-listener.done:
		}
	}
	return errors.Join(shutdownErrors...)
}

func (p *DNSFilter) Resolve(w dns.ResponseWriter, r *dns.Msg) {
	p.resolveRequest(context.Background(), w, r)
}

func (p *DNSFilter) resolveRequest(parent context.Context, w dns.ResponseWriter, r *dns.Msg) {
	var admitted bool
	var ip netip.Addr
	var at time.Time
	var result resolution
	defer func() {
		if recover() != nil {
			atomic.AddUint64(&p.stats.ErrorsTotal, 1)
			slog.Error("DNS handler panic recovered")
			result = resolution{}
		}
		if admitted {
			if result.decision.outcome == "" {
				result.decision = decision{outcome: failure, source: "resolver"}
			}
			p.record(r.Question[0], result, at)
			if peers := p.peers.Load(); peers != nil {
				peers.record(ip, r.Question[0].Name, result.decision)
			}
		}
	}()

	atomic.AddUint64(&p.stats.RequestsTotal, 1)

	if len(r.Question) == 0 {
		return
	}
	// Apply access control before cache lookup or any upstream work. Loopback
	// is always available for the host's own resolver; other clients need an
	// explicit network grant in the configuration.
	remote := w.RemoteAddr()
	if !p.Config.allowsClient(remote) {
		_ = writeDNSResponse(w, r, new(dns.Msg).SetRcode(r, dns.RcodeRefused))
		return
	}

	timeout := p.Config.RequestTimeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	ip = clientAddress(remote)
	admitted = reportable(r, remote)
	at = p.now()
	var err error
	result, err = p.resolve(ctx, r, slog.Default(), true, ip)
	if err != nil {
		atomic.AddUint64(&p.stats.ErrorsTotal, 1)
		slog.Error("DNS resolution failed")
		result.msg = new(dns.Msg).SetRcode(r, dns.RcodeServerFailure)
	}
	if err := writeDNSResponse(w, r, result.msg); err != nil {
		slog.Error("DNS response write failed")
	}
}

// net/http's default error log can include remote addresses, header data
// and panic values. Keep a diagnostic without copying any of those fields.
type httpDiagnostics struct{}

func (httpDiagnostics) Write(data []byte) (int, error) {
	slog.Warn("HTTP server diagnostic")
	return len(data), nil
}

// writeDNSResponse applies the current client's EDNS and transport limits to
// both fresh and cached answers. The cache owns a separate, complete copy.
func writeDNSResponse(w dns.ResponseWriter, request, response *dns.Msg) error {
	_, tcp := w.RemoteAddr().(*net.TCPAddr)
	size := dns.MinMsgSize
	if opt := request.IsEdns0(); opt != nil {
		size = min(maxUDPPayloadSize, max(dns.MinMsgSize, int(opt.UDPSize())))
		if upstream := response.IsEdns0(); upstream == nil {
			response.SetEdns0(maxUDPPayloadSize, opt.Do())
		} else if response.IsTsig() == nil {
			upstream.SetUDPSize(maxUDPPayloadSize)
			// Padding belongs to the upstream hop. Truncate retains the entire OPT.
			upstream.Option = slices.DeleteFunc(upstream.Option, func(option dns.EDNS0) bool {
				return option.Option() == dns.EDNS0PADDING
			})
		}
	} else {
		// An OPT record describes this exchange, not a previous upstream one.
		extra := response.Extra[:0]
		for _, rr := range response.Extra {
			if rr.Header().Rrtype != dns.TypeOPT {
				extra = append(extra, rr)
			}
		}
		response.Extra = extra
		if response.Rcode > 0xf {
			response = new(dns.Msg).SetRcode(request, dns.RcodeServerFailure)
		}
	}
	if tcp {
		size = dns.MaxMsgSize
		response.Compress = response.IsTsig() == nil
	} else {
		response.Truncate(size)
	}
	// Len accounts for the selected wire compression. An oversized OPT can
	// survive UDP truncation, and a repacked TCP message can exceed 65535.
	if response.Len() > size {
		if tcp {
			response = new(dns.Msg).SetRcode(request, dns.RcodeServerFailure)
		} else {
			response = new(dns.Msg).SetRcode(request, response.Rcode)
			response.Truncated = true
		}
		if opt := request.IsEdns0(); opt != nil {
			response.SetEdns0(maxUDPPayloadSize, opt.Do())
		}
	}
	return w.WriteMsg(response)
}

// ResolveDomain is a convenience method for an IN A lookup.
func (p *DNSFilter) ResolveDomain(ctx context.Context, domain string, originalMsgID uint16, logger *slog.Logger) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(domain), dns.TypeA)
	m.Id = originalMsgID
	return p.lookup(ctx, m, logger, false)
}

func (p *DNSFilter) upstream(ctx context.Context, request *dns.Msg, logger *slog.Logger, pl lookupPlan) (resolution, error) {
	m := request.Copy()
	if pl.whitelist {
		resolver := p.Config.Resolvers["resolver_unfiltered"]
		if resolver == nil {
			return resolution{}, errors.New("resolver_unfiltered not found for whitelisted domain")
		}
		logger.Debug("whitelist match")
		result := resolveSafely(ctx, resolver, m, logger)
		if result.err != nil {
			return resolution{}, fmt.Errorf("failed to resolve whitelisted domain: %w", result.err)
		}
		return resolution{msg: result.msg, decision: classify(result.msg, "whitelist")}, nil
	}
	// Ask filtering upstreams for EDE even for legacy clients. The downstream
	// writer removes OPT when the client did not request EDNS. Signed queries
	// cannot be altered without invalidating their authentication.
	if (pl.ads || pl.primary != "unfiltered") && m.IsEdns0() == nil && !signed(m) {
		m.SetEdns0(maxUDPPayloadSize, false)
	}

	primary := p.Config.Resolvers[resolverForRole[pl.primary]]
	if primary == nil {
		return resolution{}, errors.New("configured primary resolver not found")
	}
	return p.resolveConcurrently(ctx, m, primary, logger, pl)
}

type resolveResult struct {
	msg         *dns.Msg
	gotFiltered bool
	err         error
	receivedAt  time.Time
}

func ageResolveResults(results []resolveResult) {
	for i := range results {
		if results[i].msg != nil && results[i].msg.IsTsig() == nil {
			// Include time spent waiting for the other resolver in this TTL.
			results[i].msg = results[i].msg.Copy()
			ageResponseTTL(results[i].msg, uint64(max(0, time.Since(results[i].receivedAt)/time.Second)))
		}
	}
}

func resolveSafely(ctx context.Context, resolver *Resolver, m *dns.Msg, logger *slog.Logger) (result resolveResult) {
	if resolver == nil {
		return resolveResult{err: errors.New("resolver is missing")}
	}
	defer func() {
		if rec := recover(); rec != nil {
			logger.Error("resolver panic recovered")
			result = resolveResult{err: errors.New("resolver panic")}
		}
	}()
	result.msg, result.gotFiltered, result.err = resolver.resolve(ctx, m.Copy(), logger)
	result.receivedAt = time.Now()
	return result
}

func (p *DNSFilter) resolveConcurrently(ctx context.Context, m *dns.Msg, primary *Resolver, logger *slog.Logger, pl lookupPlan) (resolution, error) {
	role := p.primaryRole(pl.primary)
	withAds := pl.ads
	resolvers := []*Resolver{primary}
	if withAds {
		ads := p.Config.Resolvers["resolver_anti_ads"]
		if ads == nil {
			return resolution{}, errors.New("resolver_anti_ads not found")
		}
		resolvers = append(resolvers, ads)
	}

	// Each resolver shares the request deadline, but an individual error must
	// not cancel another resolver's verdict. Completion order is not policy.
	results := make([]resolveResult, len(resolvers))
	var wg sync.WaitGroup
	for i, resolver := range resolvers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = resolveSafely(ctx, resolver, m, logger)
		}()
	}
	wg.Wait()
	ageResolveResults(results)

	// Preserve selection precedence, including ordinary NXDOMAIN.
	for i, result := range results {
		if result.gotFiltered {
			atomic.AddUint64(&p.stats.BlockedTotal, 1)
			return selected(results, i, role), nil
		}
	}
	for i, result := range results {
		if result.err != nil {
			return resolution{}, fmt.Errorf("resolver %s failed: %w", resolvers[i].Name, result.err)
		}
	}
	primaryMsg := results[0].msg
	// Preserve negative/error RCODEs from the primary. An ads resolver's error
	// response, however, must never authorize a successful primary response.
	if primaryMsg.Rcode == dns.RcodeSuccess && withAds {
		adsMsg := results[1].msg
		if adsMsg.Rcode != dns.RcodeSuccess || adsMsg.Truncated {
			return resolution{}, fmt.Errorf("ads filter did not complete: rcode=%s truncated=%t", dns.RcodeToString[adsMsg.Rcode], adsMsg.Truncated)
		}
		if primaryMsg.IsTsig() != nil {
			return resolution{}, errors.New("cannot combine a signed response with an ads filter verdict")
		}
		primaryTTL, _ := responseTTL(primaryMsg)
		adsTTL, _ := responseTTL(adsMsg)
		// A verdict without a cacheable lifetime authorizes only this lookup.
		limitResponseTTL(primaryMsg, min(primaryTTL, adsTTL))
	}
	return selected(results, 0, role), nil
}

// Config Definitions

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
	data, err := os.ReadFile(path)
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
