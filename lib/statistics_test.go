package lib

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
)

func statsStore(t *testing.T) *storage.Store {
	t.Helper()
	s, err := storage.Open(t.Context(), filepath.Join(t.TempDir(), "state", "dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func statsProxy(t *testing.T, handler func(*dns.Msg) (*dns.Msg, error)) *DNSFilter {
	t.Helper()
	cfg := &Config{AllowedClients: []string{"10.99.0.0/24"}, ListenAddr: "127.0.0.1:0", FilterPorn: true, Resolvers: map[string]*Resolver{"resolver_anti_porn": {Addr: "1.1.1.3:53", Name: "private-resolver.test", dnsClient: &mockDNSClient{Handler: handler}}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return &DNSFilter{Config: cfg, Cache: NewDNSCache(50, 1), stats: &Stats{}}
}

func negative(q *dns.Msg, code uint16) *dns.Msg {
	r := new(dns.Msg).SetRcode(q, dns.RcodeNameError)
	r.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "test.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60}, Ns: "ns.test.", Mbox: "m.test.", Minttl: 60}}
	if code != 0 {
		r.SetEdns0(1232, false)
		r.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: code, ExtraText: "private-EDE-text"}}
	}
	return r
}

func queryFrom(p *DNSFilter, ip, domain string, tcp bool) *dns.Msg {
	w := &mockResponseWriter{remoteAddr: &net.UDPAddr{IP: net.ParseIP(ip)}}
	if tcp {
		w.remoteAddr = &net.TCPAddr{IP: net.ParseIP(ip)}
	}
	p.Resolve(w, new(dns.Msg).SetQuestion(domain, dns.TypeA))
	return w.lastMsg
}

func TestDecisionReplay(t *testing.T) {
	s := statsStore(t)
	var calls atomic.Int32
	p := statsProxy(t, func(q *dns.Msg) (*dns.Msg, error) {
		n := calls.Add(1)
		if q.Question[0].Name == "absent.test." {
			return negative(q, 0), nil
		}
		if n == 1 {
			return negative(q, 17), nil
		}
		return handlerPass(q)
	})
	var elapsed atomic.Int64
	start := time.Date(2026, 1, 1, 0, 59, 45, 0, time.UTC)
	p.Cache.now = func() time.Time { return start.Add(time.Duration(elapsed.Load()) * time.Second) }
	p.Config.Statistics = StatisticsConfig{Hourly: true, UpstreamObservations: true}
	stop := p.startCollector(s)
	queryFrom(p, "10.99.0.1", "Blocked.test.", false)
	elapsed.Store(10)
	queryFrom(p, "10.99.0.2", "Blocked.test.", false)
	elapsed.Store(20)
	queryFrom(p, "10.99.0.3", "Blocked.test.", true)
	queryFrom(p, "10.99.0.3", "absent.test.", false)
	stop()
	stats := p.reporting.metrics()
	if stats.Admitted != 4 || stats.Confirmed != 3 || stats.Percentage != 75 || stats.Inferred != 0 || stats.Failures != 0 {
		t.Fatalf("incorrect totals: %+v", stats)
	}
	if calls.Load() != 2 || p.stats.snapshot().CacheHits != 2 || p.stats.snapshot().BlockedTotal != 2 {
		t.Fatalf("calls=%d legacy=%+v", calls.Load(), p.stats.snapshot())
	}
	assertReplayData(t, s, start)
	elapsed.Store(60)
	if answer := queryFrom(p, "10.99.0.3", "Blocked.test.", false); answer.Rcode != dns.RcodeSuccess || calls.Load() != 3 {
		t.Fatal("observation influenced a later lookup")
	}
}

func assertReplayData(t *testing.T, s *storage.Store, start time.Time) {
	t.Helper()
	obs, err := s.Observations(t.Context(), start.Add(time.Minute))
	if err != nil || len(obs) != 1 {
		t.Fatalf("observations=%+v %v", obs, err)
	}
	o := obs[0]
	if o.Domain != "blocked.test." || o.EDE != 17 || o.Role != "family" || o.Label != "Family filter" || o.Count != 1 || o.Last != start.Unix() || o.Expires != start.Add(7*24*time.Hour).Unix() {
		t.Fatalf("wrong evidence: %+v", o)
	}
	assertReplayHours(t, s, start)
}
func assertReplayHours(t *testing.T, s *storage.Store, start time.Time) {
	t.Helper()
	hours, err := s.Hours(t.Context(), start.Add(time.Minute))
	if err != nil || len(hours) != 3 {
		t.Fatalf("hours=%+v %v", hours, err)
	}
	if hours[0].Count != 1 || hours[0].Outcome != confirmed || hours[1].Outcome != ordinary || hours[2].Count != 2 || hours[2].Outcome != confirmed {
		t.Fatalf("buckets %+v", hours)
	}
}

func TestDecisionEvidence(t *testing.T) {
	req := new(dns.Msg).SetQuestion("evidence.test.", dns.TypeA)
	zero, _ := handlerBlockZeroIP(req)
	for _, tc := range []struct {
		name, role string
		msg        *dns.Msg
		want       string
	}{
		{"zero", "malware", zero, inferred},
		{"unfiltered", "unfiltered", zero, ordinary},
		{"whitelist", "whitelist", negative(req, 0), ordinary},
		{"plain NXDOMAIN", "ads", negative(req, 0), ordinary},
		{"negative EDE", "family", negative(req, 15), confirmed},
		{"non-policy EDE", "malware", negative(req, 6), ordinary},
		{"no data", "ads", new(dns.Msg).SetReply(req), ordinary},
		{"server failure", "ads", new(dns.Msg).SetRcode(req, dns.RcodeServerFailure), failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := classify(tc.msg, tc.role); got.outcome != tc.want {
				t.Fatalf("%+v", got)
			}
		})
	}
	for _, code := range []uint16{15, 16, 17, 18} {
		m := negative(req, code)
		m.Rcode = dns.RcodeSuccess
		if got := classify(m, "ads"); got.outcome != confirmed || got.ede != code {
			t.Errorf("%+v", got)
		}
	}
}

func TestOneReasonForMultipleMatches(t *testing.T) {
	h := setupPolicy(t)
	h.edit("deny ad.test exact")
	q := new(dns.Msg).SetQuestion("ad.test.", dns.TypeA)
	msg, err := h.filter.resolve(t.Context(), q, slog.Default(), true, netip.Addr{})
	if err != nil || msg.decision.source != "custom" || strings.Join(msg.decision.matches, ",") != "custom,list:ads" {
		t.Fatalf("local attribution %+v %v", msg.decision, err)
	}
	pair := []resolveResult{
		{decision: classify(negative(q, 15), "malware")},
		{decision: classify(negative(q, 17), "ads")},
	}
	got := selected(pair, 0).decision
	if got.ede != 15 || got.source != "malware" || strings.Join(got.matches, ",") != "malware,ads" {
		t.Fatalf("upstream attribution %+v", got)
	}
	pair[0].decision = classify(negative(q, 0), "malware")
	if got = selected(pair, 0).decision; got.outcome != ordinary {
		t.Fatalf("unselected EDE: %+v", got)
	}
}

func TestRequestAccountingExclusions(t *testing.T) {
	p := statsProxy(t, handlerPass)
	if m := p.reporting.metrics(); m.Percentage != 0 {
		t.Fatal("nonzero initial percentage")
	}
	queryFrom(p, "192.0.2.1", "rejected.test.", false)
	w := &mockResponseWriter{remoteAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}}
	p.Resolve(w, new(dns.Msg))
	p.Resolve(w, new(dns.Msg).SetQuestion(".", dns.TypeNS))
	p.metricsHandler(nil).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if p.reporting.metrics().Admitted != 0 {
		t.Fatal("counted an invalid, rejected, probe or metrics request")
	}
	queryFrom(p, "10.99.0.5", "ok.test.", false)
	queryFrom(p, "10.99.0.5", "ok.test.", true)
	if p.reporting.metrics().Admitted != 2 {
		t.Fatal("each admitted transport counts once")
	}
}

func TestStatsPrivacy(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)
	p := statsProxy(t, func(q *dns.Msg) (*dns.Msg, error) {
		switch q.Question[0].Name {
		case "panic.test.":
			panic("private-panic")
		case "error.test.":
			return nil, errors.New("https://secret:credential@private-resolver.test/query")
		default:
			return negative(q, 17), nil
		}
	})
	for _, domain := range []string{"private-name.test.", "panic.test.", "error.test."} {
		queryFrom(p, "10.99.0.49", domain, false)
	}
	_, _ = httpDiagnostics{}.Write([]byte("GET /private-name.test 10.99.0.49 private-panic"))
	rec := httptest.NewRecorder()
	p.metricsHandler(nil).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	var metrics DecisionMetrics
	if err := json.Unmarshal(rec.Body.Bytes(), &metrics); err != nil || metrics.Failures != 2 || metrics.Confirmed != 1 {
		t.Fatalf("metrics %s err=%v", rec.Body.String(), err)
	}
	for _, secret := range []string{"private-name", "private-resolver", "10.99.0.49", "private-panic", "credential", "private-EDE-text", "error.test", "panic.test"} {
		if strings.Contains(buf.String()+rec.Body.String(), secret) {
			t.Errorf("sensitive data %q leaked to logs or metrics", secret)
		}
	}
}

func TestQueueDropsAndOptIn(t *testing.T) {
	c := &collector{metrics: &accounting{}, queue: make(chan storage.Event, 1), config: StatisticsConfig{Hourly: true}}
	q := dns.Question{Name: "name.test.", Qtype: dns.TypeA}
	result := resolution{decision: decision{outcome: confirmed, source: "ads", ede: 17}}
	c.submit(q, result, time.Now())
	c.submit(q, result, time.Now())
	if got := <-c.queue; got.Domain != "" || got.EDE != 0 {
		t.Fatal("named evidence enqueued without consent")
	}
	if got := c.metrics.metrics(); !got.Degraded || got.QueueDrops != 1 {
		t.Fatalf("drops %+v", got)
	}
	c.config = StatisticsConfig{UpstreamObservations: true}
	result.cached = true
	c.submit(q, result, time.Now())
	result.cached = false
	result.coalesced = true
	c.submit(q, result, time.Now())
	result.coalesced = false
	result.decision = decision{outcome: inferred, source: "ads"}
	c.submit(q, result, time.Now())
	if len(c.queue) != 0 {
		t.Fatal("cache hit, coalesced request or inference persisted")
	}
}

func TestBlockedWriterShutdown(t *testing.T) {
	s := statsStore(t)
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() { done <- s.Write(t.Context(), func(*sql.Tx) error { close(entered); <-release; return nil }) }()
	<-entered
	defer func() {
		close(release)
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	p := statsProxy(t, handlerPass)
	p.Config.Statistics.Hourly = true
	stop := p.startCollector(s)
	for range batchLimit {
		queryFrom(p, "10.99.0.1", "ok.test.", false)
	}
	started := time.Now()
	stop()
	if m := p.reporting.metrics(); !m.Degraded || m.WriteDrops != batchLimit || m.FlushErrors == 0 || time.Since(started) > 2*time.Second {
		t.Fatalf("unbounded or silent failure: %+v", m)
	}
}

func TestStatisticsClosedStore(t *testing.T) {
	s, err := storage.Open(t.Context(), filepath.Join(t.TempDir(), "state", "dns.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	p := statsProxy(t, handlerPass)
	p.Config.Statistics.Hourly = true
	stop := p.startCollector(s)
	got := queryFrom(p, "10.99.0.1", "ok.test.", false)
	stop()
	if got.Rcode != dns.RcodeSuccess || p.reporting.metrics().WriteDrops != 1 {
		t.Fatal("storage failure disrupted DNS or went unreported")
	}
}

func TestCookieRetryCountsOnce(t *testing.T) {
	var calls atomic.Int32
	p := statsProxy(t, func(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("unexpected client") })
	p.Config.Resolvers["resolver_anti_porn"].dnsClient = contextDNSClient(func(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
		r := new(dns.Msg).SetReply(q)
		if calls.Add(1) == 1 {
			r.Rcode = dns.RcodeBadCookie
			r.SetEdns0(1232, false)
			r.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Cookie: "000102030405060708090a0b0c0d0e0f"}}
			return r, nil
		}
		return negative(q, 17), nil
	})
	q := new(dns.Msg).SetQuestion("cookie.test.", dns.TypeA)
	q.SetEdns0(1232, false)
	q.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Cookie: "0001020304050607"}}
	p.Resolve(&mockResponseWriter{remoteAddr: &net.UDPAddr{IP: net.ParseIP("10.99.0.10")}}, q)
	if m := p.reporting.metrics(); m.Admitted != 1 || m.Confirmed != 1 || calls.Load() != 2 {
		t.Fatalf("retry counted incorrectly: %+v calls=%d", m, calls.Load())
	}
}

func TestReportingBatchThreshold(t *testing.T) {
	s := statsStore(t)
	p := statsProxy(t, handlerBlockZeroIP)
	p.Config.Database.FlushInterval = time.Hour
	p.Config.Statistics.Hourly = true
	stop := p.startCollector(s)
	defer stop()
	for range batchLimit {
		queryFrom(p, "10.99.0.2", "inferred.test.", false)
	}
	if m := p.reporting.metrics(); m.Inferred != batchLimit || m.Confirmed != 0 || m.Percentage != 0 {
		t.Fatalf("inference counters: %+v", m)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		rows, err := s.Hours(t.Context(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		var n int64
		for _, row := range rows {
			n += row.Count
		}
		if n == batchLimit {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("batch threshold failed: %v", rows)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPeriodicFlushAndAdminPurge(t *testing.T) {
	s := statsStore(t)
	m, err := policy.New(t.Context(), s, policy.Defaults(), false)
	if err != nil {
		t.Fatal(err)
	}
	run := func(command string) any {
		t.Helper()
		value, err := m.Execute(t.Context(), []string{command})
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	p := statsProxy(t, func(q *dns.Msg) (*dns.Msg, error) { return negative(q, 17), nil })
	p.Config.Database.FlushInterval = 10 * time.Millisecond
	p.Config.Statistics.UpstreamObservations = true
	stop := p.startCollector(s)
	queryFrom(p, "10.99.0.2", "first.test.", false)
	deadline := time.Now().Add(time.Second)
	for len(run("observations").([]storage.Observation)) == 0 {
		if time.Now().After(deadline) {
			stop()
			t.Fatal("timer failed to flush")
		}
		time.Sleep(time.Millisecond)
	}
	queryFrom(p, "10.99.0.2", "second.test.", false)
	run("purge-observations")
	queryFrom(p, "10.99.0.3", "first.test.", false)
	stop()
	if rows := run("observations").([]storage.Observation); len(rows) != 0 {
		t.Fatalf("purged observation resurrected: %+v", rows)
	}
	if rows := run("statistics").([]storage.Hour); len(rows) != 0 {
		t.Fatalf("unexpected hourly storage: %+v", rows)
	}
}
