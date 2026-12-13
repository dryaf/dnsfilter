package lib

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/errgroup"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
)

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
		_ = ln.Close()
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

// Run serves DNS until interrupted by SIGINT or SIGTERM.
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
	defer func() { _ = tcp.Close() }()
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
	defer func() { _ = udp.Close() }()

	var metricsListener net.Listener
	if p.Config.MetricsAddr != "" {
		metricsListener, err = lc.Listen(parent, "tcp", p.Config.MetricsAddr)
		if err != nil {
			return fmt.Errorf("metrics listener failed: %w", err)
		}
		defer func() { _ = metricsListener.Close() }()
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
	listeners := p.startDNS(g, ctx, tcp, udp)
	metricsServer := p.startMetrics(g, ctx, store, metricsListener, listeners)
	g.Go(func() error {
		<-ctx.Done()
		return shutdownServers(metricsServer, listeners)
	})
	return g.Wait()
}

func (p *DNSFilter) startDNS(g *errgroup.Group, ctx context.Context, tcp net.Listener, udp net.PacketConn) []dnsListener {
	timeout := p.Config.requestTimeout()
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		p.resolveRequest(ctx, w, r)
	})
	newListener := func(name string, server *dns.Server) dnsListener {
		server.ReadTimeout, server.WriteTimeout = timeout, timeout
		server.Handler = handler
		return dnsListener{name: name, server: server, started: make(chan struct{}), done: make(chan struct{})}
	}
	listeners := []dnsListener{
		newListener("udp", &dns.Server{PacketConn: udp, UDPSize: dns.DefaultMsgSize}),
		newListener("tcp", &dns.Server{Listener: tcp}),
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
	return listeners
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
