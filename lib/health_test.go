package lib

import (
	"crypto/x509"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
)

func TestOperationalEvidence(t *testing.T) {
	now := time.Unix(10000, 0)
	resolver := &Resolver{lastExchange: new(atomic.Int64), previousFailure: new(atomic.Int64)}
	cfg := &Config{Resolvers: map[string]*Resolver{"resolver_unfiltered": resolver}}
	for _, tc := range []struct {
		last, prior int64
		want        string
	}{
		{0, 0, Unknown}, {-9999, 0, Unknown}, {-9999, 9998, Warning}, {-9999, 9500, Unknown}, {9999, 9998, Healthy}, {10001, 0, Unknown}, {-9600, 9599, Unknown},
	} {
		resolver.lastExchange.Store(tc.last)
		resolver.previousFailure.Store(tc.prior)
		var r Report
		r.resolvers(now, cfg)
		if r.Findings[0].Severity != tc.want {
			t.Errorf("%v got %v", tc, r)
		}
	}
	for _, tc := range []struct {
		days        int
		host, state string
	}{
		{31, "admin.test", Healthy}, {30, "admin.test", Warning}, {7, "admin.test", Critical}, {0, "admin.test", Critical}, {32, "other.test", Critical},
	} {
		var r Report
		r.certificate(now, AdminConfig{Enabled: true, Origin: "https://admin.test"}, &x509.Certificate{DNSNames: []string{tc.host}, NotAfter: now.Add(time.Hour * 24 * time.Duration(tc.days))}, "admin.loaded")
		if r.Findings[0].Severity != tc.state {
			t.Errorf("%v got %v", tc, r)
		}
	}
	var r Report
	r.Space(now, storage.Metrics{FreeBytes: 8 << 20, SizeBytes: 4 << 20})
	r.Space(now, storage.Metrics{FreeBytes: 1})
	r.events(now, "storage.write", "test", "write", 9999)
	r.events(now, "statistics.drops", "test", "drop", 9699)
	r.events(now, "storage.maintenance", "test", "clock", 10001)
	for i, want := range []string{Warning, Critical, Warning, Healthy, Unknown} {
		if r.Findings[i].Severity != want {
			t.Error(r.Findings[i])
		}
	}
}

func TestListReportAndRedaction(t *testing.T) {
	var r Report
	r.Lists(time.Now(), &Config{FilterAds: true, Blocklists: policy.Config{Mode: "local"}}, []policy.Source{
		{Name: "off", Stale: true}, {Name: "feed", Active: 1, Entries: 2, Enabled: true, ProfilesOnly: true, Stale: true, LastError: "secret"},
	})
	r.Sort()
	data, err := json.Marshal(r)
	if err != nil || strings.Contains(string(data), "secret") || r.Findings[0].Code != "list.default" || r.Findings[1].Severity != Warning || r.Findings[2].Severity != Disabled {
		t.Fatal(string(data))
	}
}

func TestRuntimeReportAccess(t *testing.T) {
	p := &DNSFilter{Config: &Config{MetricsAddr: "127.0.0.1:8080"}}
	for _, remote := range []string{"127.0.0.1:1234", "10.99.0.2:1234"} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/diagnostics", nil)
		req.RemoteAddr = remote
		p.metricsHandler(nil).ServeHTTP(w, req)
		if (w.Code == 200) != strings.HasPrefix(remote, "127.") {
			t.Error(w.Code)
		}
	}
	b := signedInBrowser(t)
	for _, path := range []string{"/admin", "/admin/diagnostics"} {
		if !strings.Contains(b.expect(t, path, nil, 200), "Operational checks") {
			t.Error(path)
		}
	}
}

func TestCertificateReload(t *testing.T) {
	var r Report
	now := time.Now()
	r.Findings = []Finding{{Code: "admin.files", Severity: Healthy, CertificateSHA256: "new"}}
	r.MergeRuntime(now, []Finding{{Code: "admin.loaded", Severity: Healthy, CertificateSHA256: "old"}})
	r.Sort()
	if r.Findings[0].Code != "admin.reload" || r.Findings[0].Severity != Warning {
		t.Fatal(r)
	}
}

func TestObservationsRequireDeliberateView(t *testing.T) {
	b := signedInBrowser(t)
	b.expect(t, "/admin/observations", nil, 405)
	b.expect(t, "/admin/observations", url.Values{}, 404)
	b.dash.proxy.Config.Statistics.UpstreamObservations = true
	page := b.expect(t, "/admin/diagnostics", nil, 200)
	if !strings.Contains(page, "View retained observations") || strings.Contains(page, "No retained evidence") {
		t.Fatal("diagnostics exposed observation details")
	}
	if !strings.Contains(b.expect(t, "/admin/observations", url.Values{}, 200), "No retained evidence") {
		t.Fatal("missing explicit observation view")
	}
}

func TestResolverFailuresClearOnNegativeAnswer(t *testing.T) {
	code := dns.RcodeServerFailure
	resolver := &Resolver{lastExchange: new(atomic.Int64), previousFailure: new(atomic.Int64),
		dnsClient: &mockDNSClient{Handler: func(m *dns.Msg) (*dns.Msg, error) { return new(dns.Msg).SetRcode(m, code), nil }}}
	cfg := &Config{Resolvers: map[string]*Resolver{"resolver_unfiltered": resolver}}
	for _, want := range []string{Unknown, Warning, Healthy} {
		if want == Healthy {
			code = dns.RcodeNameError
		}
		_, _, err := resolver.resolve(t.Context(), new(dns.Msg).SetQuestion("example.test.", dns.TypeA), slog.Default())
		if err != nil {
			t.Fatal(err)
		}
		var r Report
		r.resolvers(time.Now(), cfg)
		if r.Findings[0].Severity != want {
			t.Fatalf("expected %s, got %+v", want, r.Findings)
		}
	}
}
