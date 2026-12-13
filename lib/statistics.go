package lib

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/dryaf/dnsfilter/internal/storage"
)

// StatisticsConfig independently opts into anonymous aggregates and named evidence.
type StatisticsConfig struct {
	Hourly               bool `yaml:"hourly"`
	UpstreamObservations bool `yaml:"upstream_observations"`
}

func (c StatisticsConfig) enabled() bool { return c.Hourly || c.UpstreamObservations }

// DecisionMetrics counts final results of admitted client questions only.
type DecisionMetrics struct {
	// Dashboard hit rate uses the same admitted sample as its denominator.
	cacheHits   uint64
	Admitted    uint64  `json:"admitted_requests_total"`
	Confirmed   uint64  `json:"confirmed_blocks_total"`
	Inferred    uint64  `json:"inferred_blocks_total"`
	Failures    uint64  `json:"resolution_failures_total"`
	Percentage  float64 `json:"confirmed_block_percentage"`
	QueueDrops  uint64  `json:"statistics_queue_drops_total"`
	WriteDrops  uint64  `json:"statistics_write_drops_total"`
	FlushErrors uint64  `json:"statistics_flush_errors_total"`
	Degraded    bool    `json:"statistics_degraded"`
}

type accounting struct {
	lastDrop atomic.Int64
	mu       sync.Mutex
	totals   DecisionMetrics
	activity activityRing
}

func (a *accounting) metrics() DecisionMetrics {
	a.mu.Lock()
	m := a.totals
	a.mu.Unlock()
	return m.calculated()
}

func (m DecisionMetrics) calculated() DecisionMetrics {
	if m.Admitted != 0 {
		m.Percentage = 100 * float64(m.Confirmed) / float64(m.Admitted)
	}
	m.Degraded = m.QueueDrops+m.WriteDrops != 0
	return m
}

func (a *accounting) record(outcome string, cached bool, at time.Time, chart bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.totals.Admitted++
	if chart {
		a.activity.record(at, outcome)
	}
	if cached {
		a.totals.cacheHits++
	}
	switch outcome {
	case confirmed:
		a.totals.Confirmed++
	case inferred:
		a.totals.Inferred++
	case failure:
		a.totals.Failures++
	}
}

const (
	queueCapacity = 2048
	batchLimit    = 128
)

type collector struct {
	config  StatisticsConfig
	metrics *accounting
	store   *storage.Store
	queue   chan storage.Event
	drain   chan struct{}
	done    chan struct{}
	now     func() time.Time
}

func (p *DNSFilter) now() time.Time {
	if p.Cache != nil {
		return p.Cache.now()
	}
	return time.Now()
}

func (p *DNSFilter) startCollector(store *storage.Store) func() {
	if !p.Config.Statistics.enabled() {
		return func() {}
	}
	c := &collector{
		config: p.Config.Statistics, metrics: &p.reporting, store: store,
		queue: make(chan storage.Event, queueCapacity),
		drain: make(chan struct{}), done: make(chan struct{}), now: p.now,
	}
	p.collector.Store(c)
	interval := p.Config.Database.FlushInterval
	if interval == 0 {
		interval = 5 * time.Second
	}
	// The DNS group shuts down first. Keep processing its last completions
	// until the listeners finish, then bound any remaining database work.
	ctx, cancel := context.WithCancel(context.Background())
	go c.run(ctx, interval)
	return func() {
		p.collector.Store(nil)
		close(c.drain)
		timer := time.AfterFunc(time.Second, cancel)
		<-c.done
		timer.Stop()
		cancel()
	}
}

func (c *collector) submit(q dns.Question, result resolution, at time.Time) {
	d := result.decision
	event := storage.Event{At: at.Unix(), Source: d.source}
	if c.config.Hourly {
		event.Outcome = d.outcome
	}
	if c.config.UpstreamObservations && !result.cached && !result.coalesced && d.outcome == confirmed && d.ede != 0 {
		event.Epoch = c.store.Epoch()
		event.Domain = dns.CanonicalName(q.Name)
		event.QueryType = q.Qtype
		event.EDE = d.ede
	}
	if event.Outcome == "" && event.Domain == "" {
		return
	}
	select {
	case c.queue <- event:
	default:
		c.metrics.mu.Lock()
		c.metrics.totals.QueueDrops++
		c.metrics.lastDrop.Store(at.Unix())
		c.metrics.mu.Unlock()
	}
}

func (c *collector) run(ctx context.Context, interval time.Duration) {
	defer close(c.done)
	tick := time.NewTicker(interval)
	defer tick.Stop()
	batch := make([]storage.Event, 0, batchLimit)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := c.store.Flush(ctx, batch, c.now()); err != nil {
			c.metrics.mu.Lock()
			c.metrics.totals.FlushErrors++
			c.metrics.lastDrop.Store(c.now().Unix())
			c.metrics.totals.WriteDrops += uint64(len(batch))
			c.metrics.mu.Unlock()
		}
		clear(batch)
		batch = batch[:0]
	}
	for {
		select {
		case event := <-c.queue:
			batch = append(batch, event)
			if len(batch) == batchLimit {
				flush()
			}
		case <-tick.C:
			flush()
		case <-c.drain:
			for len(c.queue) > 0 {
				batch = append(batch, <-c.queue)
				if len(batch) == batchLimit {
					flush()
				}
			}
			flush()
			return
		}
	}
}
