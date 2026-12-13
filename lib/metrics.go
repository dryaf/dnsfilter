package lib

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
)

// Stats contains the original process-wide DNS counters exposed by /metrics.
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

// net/http's default error log can include remote addresses, header data
// and panic values. Keep a diagnostic without copying any of those fields.
type httpDiagnostics struct{}

func (httpDiagnostics) Write(data []byte) (int, error) {
	slog.Warn("HTTP server diagnostic")
	return len(data), nil
}

// Publish listener readiness only once both DNS servers have started.
func (p *DNSFilter) startMetrics(g *errgroup.Group, ctx context.Context, store *storage.Store, ln net.Listener, listeners []dnsListener) *http.Server {
	if ln == nil {
		return nil
	}
	server := &http.Server{
		Handler:           p.metricsHandler(store),
		ErrorLog:          log.New(httpDiagnostics{}, "", 0),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	g.Go(func() error {
		for _, listener := range listeners {
			select {
			case <-listener.started:
			case <-ctx.Done():
				return nil
			}
		}
		if err := server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("metrics server failed: %w", err)
		}
		return nil
	})
	return server
}
