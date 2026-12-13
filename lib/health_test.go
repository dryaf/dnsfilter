package lib

import (
	"crypto/x509"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
)

func TestOperationalEvidence(t *testing.T) {
	now := time.Unix(10000, 0)
	for _, tc := range []struct {
		sample exchangeSample
		want   string
	}{
		{exchangeSample{}, Unknown},
		{exchangeSample{at: 9999, failed: true}, Unknown},
		{exchangeSample{at: 9999, failed: true, previousFailure: 9998}, Warning},
		{exchangeSample{at: 9999, failed: true, previousFailure: 9500}, Unknown},
		{exchangeSample{at: 9999}, Healthy},
		{exchangeSample{at: 10001}, Unknown},
		{exchangeSample{at: 9600, failed: true, previousFailure: 9599}, Unknown},
	} {
		if got, _ := tc.sample.status(now.Unix()); got != tc.want {
			t.Errorf("%v got %s", tc, got)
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
	var code int
	p := statsProxy(t, func(m *dns.Msg) (*dns.Msg, error) { return new(dns.Msg).SetRcode(m, code), nil })
	for _, tc := range []struct {
		rcode int
		want  string
	}{
		{dns.RcodeServerFailure, Unknown},
		{dns.RcodeServerFailure, Warning},
		{dns.RcodeNameError, Healthy},
		{dns.RcodeRefused, Unknown},
	} {
		code = tc.rcode
		if _, err := p.ResolveDomain(t.Context(), "example.test", 1, slog.Default()); err != nil {
			t.Fatal(err)
		}
		var r Report
		r.resolvers(time.Now(), p.Config)
		if r.Findings[0].Severity != tc.want {
			t.Fatalf("expected %s, got %+v", tc.want, r.Findings)
		}
	}
}

func TestResolverHealthTracksDecisions(t *testing.T) {
	for _, tc := range []struct {
		name      string
		code      int
		truncated bool
		ede       uint16
		want      string
	}{
		{"refused", dns.RcodeRefused, false, 0, Warning},
		{"format error", dns.RcodeFormatError, false, 0, Warning},
		{"incomplete", dns.RcodeSuccess, true, 0, Warning},
		{"policy refusal", dns.RcodeRefused, false, dns.ExtendedErrorCodeFiltered, Healthy},
		{"no data", dns.RcodeSuccess, false, 0, Healthy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := statsProxy(t, func(q *dns.Msg) (*dns.Msg, error) {
				r := negative(q, tc.ede)
				r.Rcode, r.Truncated = tc.code, tc.truncated
				return r, nil
			})
			for i := range 2 {
				_, err := p.ResolveDomain(t.Context(), "example.test", uint16(i), slog.Default())
				if err != nil {
					t.Fatal(err)
				}
			}
			var r Report
			r.resolvers(time.Now(), p.Config)
			if got := r.Findings[0].Severity; got != tc.want {
				t.Errorf("expected %s, got %s", tc.want, got)
			}
			status := p.Config.resolverStatus()["anti_porn"]
			if status.Checked <= 0 || (status.State == "Exchange failed") != (tc.want == Warning) {
				t.Errorf("dashboard disagrees with expected %s: %+v", tc.want, status)
			}
		})
	}
}
