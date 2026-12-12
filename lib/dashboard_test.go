package lib

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/dryaf/dnsfilter/internal/password"
	"github.com/dryaf/dnsfilter/internal/policy"
)

func dashboardTest(t *testing.T) *dashboard {
	t.Helper()
	p := statsProxy(t, func(q *dns.Msg) (*dns.Msg, error) { return negative(q, 17), nil })
	cfg := dashboardDefaults()
	cfg.Enabled = true
	cfg.ListenAddr = "10.99.0.1:80"
	p.Config.Dashboard = cfg
	if err := p.Config.validateDashboard(); err != nil {
		t.Fatal(err)
	}
	peers := newPeerStore(p.Config, p.now)
	p.peers.Store(peers)
	return &dashboard{proxy: p, peers: peers, job: make(chan struct{}, 1)}
}

func personalRequest(d *dashboard, ip, method, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://10.99.0.1"+path, nil)
	r.RemoteAddr = net.JoinHostPort(ip, "12345")
	r.Header.Set("Forwarded", "for=10.99.0.2")
	r.Header.Set("X-Forwarded-For", "10.99.0.2")
	r.Header.Set("Cookie", "client=10.99.0.2")
	w := httptest.NewRecorder()
	d.handler(false).ServeHTTP(w, r)
	return w
}

func TestPersonalIsolation(t *testing.T) {
	d := dashboardTest(t)
	p := d.proxy
	a, b := "10.99.0.2", "10.99.0.3"
	if w := personalRequest(d, a, "GET", "/"); w.Code != 200 || !strings.Contains(w.Body.String(), "No recent blocks") || d.peers.prune() != 0 {
		t.Fatal(w.Body.String())
	}
	queryFrom(p, a, "first.test.", false)
	queryFrom(p, b, "second.test.", true)
	queryFrom(p, a, "shared.test.", true)
	queryFrom(p, b, "shared.test.", false)
	if p.reporting.metrics().cacheHits != 1 {
		t.Fatal("expected a shared cache hit")
	}
	for ip, hidden := range map[string]string{a: "second.test", b: "first.test", "::ffff:10.99.0.3": "first.test"} {
		w := personalRequest(d, ip, "GET", "/?client=10.99.0.2")
		body := w.Body.String()
		if w.Code != 200 || strings.Contains(body, hidden) || !strings.Contains(body, "shared.test") || !strings.Contains(body, "100.0%") || strings.Count(body, "Family filter · EDE 17") != 2 || strings.Contains(body, "private-EDE-text") {
			t.Fatal(body)
		}
		if w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Fatal(w.Header())
		}
	}
}
func TestPersonalEscapingAndAccess(t *testing.T) {
	d := dashboardTest(t)
	a := testAddress
	queryFrom(d.proxy, a, "one.test.", false)
	queryFrom(d.proxy, a, "two.test.", false)
	d.peers.record(netip.MustParseAddr(a), "<script>alert(1)</script>.", decision{outcome: inferred, source: "ads", matches: []string{"ads", "family"}})
	body := personalRequest(d, a, "GET", "/").Body.String()
	if strings.Contains(body, "<script>") || !strings.Contains(body, "&lt;script&gt;") || !strings.Contains(body, "Ads filter, Family filter") || !strings.Contains(body, "66.7%") {
		t.Fatal(body)
	}
	for _, ip := range []string{"127.0.0.1", "10.99.1.1", "::1"} {
		if w := personalRequest(d, ip, "GET", "/"); w.Code != 403 {
			t.Error(ip, w.Code)
		}
	}
	for path, code := range map[string]int{"/admin": 403, "/metrics": 404, "/admin/rules": 404, "/health": 404, "/style.css": 200} {
		if w := personalRequest(d, a, "GET", path); w.Code != code {
			t.Error(path, w.Code)
		}
	}
	if w := personalRequest(d, a, "POST", "/admin"); w.Code != 405 {
		t.Error(w.Code)
	}
	r := httptest.NewRequest("GET", "http://unexpected.test/", nil)
	r.RemoteAddr = a + ":80"
	w := httptest.NewRecorder()
	d.handler(false).ServeHTTP(w, r)
	if w.Code != 421 {
		t.Error(w.Code)
	}
}

func TestPeerLifetime(t *testing.T) {
	d := dashboardTest(t)
	cfg := &d.proxy.Config.Dashboard
	cfg.MaxClients = 2
	cfg.HistorySize = 2
	now := time.Now()
	d.peers.now = func() time.Time { return now }
	a, b, c := "10.99.0.2", "10.99.0.3", "10.99.0.4"
	snapshot := func(ip string) peerSnapshot { return d.peers.snapshot(netip.MustParseAddr(ip)) }
	for _, name := range []string{"first.test.", "second.test.", "third.test."} {
		queryFrom(d.proxy, a, name, false)
	}
	v := snapshot(a)
	if v.Total != 3 || len(v.Events) != 2 || v.Events[0].Domain != "third.test" {
		t.Fatal(v)
	}
	v.Events[0].Domain = "mutated"
	v.Filters["Family filter"] = 0
	if snapshot(a).Events[0].Domain == "mutated" || snapshot(a).Filters["Family filter"] != 3 {
		t.Fatal("snapshot aliased peer")
	}
	now = now.Add(cfg.HistoryTTL)
	if v := snapshot(a); v.Total != 3 || len(v.Events) != 0 {
		t.Fatal(v)
	}
	queryFrom(d.proxy, b, "second.test.", false)
	_ = snapshot(a)
	queryFrom(d.proxy, c, "third.test.", false)
	if snapshot(a).Total != 0 || snapshot(b).Total != 1 || d.peers.prune() != 2 {
		t.Fatal("LRU")
	}
	now = now.Add(cfg.ClientIdleTTL)
	if snapshot(c).Total != 0 || d.peers.prune() != 0 {
		t.Fatal("idle retention")
	}
}

func TestDashboardACLAndLimits(t *testing.T) {
	d := dashboardTest(t)
	cfg := d.proxy.Config
	for _, cidrs := range [][]string{{}, {"10.99.0.3/32"}, {"0.0.0.0/0"}} {
		cfg.Dashboard.AllowedClients = cidrs
		if err := cfg.validateDashboard(); err != nil {
			t.Fatal(err)
		}
		if cfg.dashboardAllowed(netip.MustParseAddr("10.99.0.2")) != (len(cidrs) > 0 && cidrs[0] == "0.0.0.0/0") || cfg.dashboardAllowed(netip.MustParseAddr("10.99.1.2")) {
			t.Fatal(cidrs)
		}
	}
	for _, addr := range []string{"0.0.0.0:80", "[::]:80", "1.1.1.1:80", "localhost:80", "10.99.0.1:0", "10.99.0.1:53"} {
		if err := validateBind(addr, ":53"); err == nil {
			t.Error(addr)
		}
	}
	if err := validateBind("[fd00::1]:80", "127.0.0.1:80"); err != nil {
		t.Fatal(err)
	}
	cfg.Dashboard.AllowedClients = []string{"broken"}
	if cfg.validateDashboard() == nil {
		t.Fatal("invalid CIDR")
	}
	cfg.Dashboard.AllowedClients = nil
	cfg.Dashboard.MaxClients = 257
	if cfg.validateDashboard() == nil {
		t.Fatal("unsafe bound")
	}
	cfg.Dashboard.Enabled = false
	cfg.Dashboard.Admin.Enabled = true
	if cfg.validateDashboard() == nil {
		t.Fatal("admin without dashboard")
	}
}

func TestPeerConcurrent(t *testing.T) {
	d := dashboardTest(t)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			ip := fmt.Sprintf("10.99.0.%d", i+1)
			for range 20 {
				queryFrom(d.proxy, ip, "shared.test.", true)
				d.peers.snapshot(netip.MustParseAddr(ip))
				d.peers.prune()
			}
		})
	}
	wg.Wait()
	if d.peers.prune() != 16 {
		t.Fatal("lost peers")
	}
}

const testOrigin = "https://admin.example.test:8443"
const testAddress = "10.99.0.2"
const testPassword = "a test password"

type browser struct {
	dash             *dashboard
	cookie           *http.Cookie
	csrf, origin, ip string
}

func (b *browser) request(path string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", testOrigin+path, nil)
	if form != nil {
		form.Set("csrf", b.csrf)
		r = httptest.NewRequest("POST", testOrigin+path, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", b.origin)
	}
	r.RemoteAddr = b.ip + ":1234"
	if b.cookie != nil {
		r.AddCookie(b.cookie)
	}
	w := httptest.NewRecorder()
	b.dash.handler(true).ServeHTTP(w, r)
	if w.Header().Get("Set-Cookie") != "" {
		cookie, err := http.ParseSetCookie(w.Header().Get("Set-Cookie"))
		if err != nil {
			panic(err)
		}
		b.cookie = cookie
	}
	if token := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(w.Body.String()); token != nil {
		b.csrf = token[1]
	}
	return w
}

func adminTest(t *testing.T) *browser {
	t.Helper()
	d := dashboardTest(t)
	d.db = statsStore(t)
	m, err := policy.New(t.Context(), d.db, policy.Defaults(), false)
	if err != nil {
		t.Fatal(err)
	}
	d.proxy.manager.Store(m)
	cfg := d.proxy.Config
	cfg.Database.Enabled = true
	cfg.Dashboard.Admin = AdminConfig{Enabled: true, Origin: testOrigin, ListenAddr: "10.99.0.1:8443", AllowedClients: []string{"10.99.0.2/31"}, TLSCertFile: "/admin.crt", TLSKeyFile: "/admin.key", PasswordHashFile: "/admin.hash"}
	if err = cfg.validateDashboard(); err != nil {
		t.Fatal(err)
	}
	hash, err := password.Generate(strings.NewReader(testPassword))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := password.Parse(hash)
	if err != nil {
		t.Fatal(err)
	}
	d.auth = newAdminAuth(parsed, time.Now)
	return &browser{dash: d, ip: testAddress, origin: testOrigin}
}

func (b *browser) expect(t *testing.T, path string, form url.Values, code int) string {
	t.Helper()
	w := b.request(path, form)
	if w.Code != code {
		t.Fatalf("%s got %d want %d: %s", path, w.Code, code, w.Body.String())
	}
	return w.Body.String()
}

func TestAdminSession(t *testing.T) {
	b := adminTest(t)
	now := time.Now()
	b.dash.auth.now = func() time.Time { return now }
	if w := personalRequest(b.dash, b.ip, "GET", "/admin?target=evil"); w.Code != 303 || w.Header().Get("Location") != testOrigin+"/admin" {
		t.Fatal(w.Header())
	}
	b.ip = "10.99.0.4"
	b.expect(t, "/admin", nil, 403)
	b.ip = testAddress
	b.expect(t, "/admin", nil, 200)
	pre := b.cookie.Value
	b.expect(t, "/admin/login", url.Values{"password": {"wrong"}}, 401)
	b.expect(t, "/admin/login", url.Values{"password": {testPassword}}, 303)
	if b.cookie.Value == pre || !b.cookie.Secure || !b.cookie.HttpOnly || b.cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("invalid session rotation")
	}
	b.ip = "10.99.0.3"
	b.expect(t, "/admin/lists", nil, 401)
	b.ip = testAddress
	queryFrom(b.dash.proxy, b.ip, "peer-only.test.", false)
	for _, tab := range []string{"", "/rules", "/lists", "/diagnostics"} {
		body := b.expect(t, "/admin"+tab, nil, 200)
		if strings.Contains(body, "peer-only.test") || strings.Contains(body, testAddress) {
			t.Fatal("peer history exposed")
		}
	}
	testAdminEdit(t, b)
	old := b.cookie
	b.expect(t, "/admin/logout", url.Values{}, 303)
	b.cookie = old
	b.expect(t, "/admin/rules", nil, 401)
	b.expect(t, "/admin", nil, 200)
	b.expect(t, "/admin/login", url.Values{"password": {testPassword}}, 303)
	now = now.Add(sessionTTL)
	b.expect(t, "/admin/rules", nil, 401)
}

func testAdminEdit(t *testing.T, b *browser) {
	t.Helper()
	m := b.dash.proxy.manager.Load()
	form := url.Values{"revision": {strconv.FormatInt(m.Settings().Revision, 10)}, "action": {"save-rule"}, "decision": {"deny"}, "domain": {"block.test"}, "scope": {"suffix"}, "ttl": {"5m"}}
	b.origin = "https://wrong.test"
	b.expect(t, "/admin/edit", form, 403)
	b.origin = testOrigin
	b.csrf = "broken"
	b.expect(t, "/admin/edit", form, 403)
	b.expect(t, "/admin", nil, 200)
	b.expect(t, "/admin/edit", form, 303)
	b.expect(t, "/admin/edit", form, 409)
	if body := b.expect(t, "/admin/rules", url.Values{"domain": {"child.block.test"}}, 200); !strings.Contains(body, "deny by custom rule") {
		t.Fatal(body)
	}
	form.Set("revision", strconv.FormatInt(m.Settings().Revision, 10))
	form.Set("action", "remove")
	b.expect(t, "/admin/edit", form, 400)
	form.Set("action", "history")
	form.Set("rows", "50")
	b.expect(t, "/admin/edit", form, 303)
	if m.Settings().HistoryRows != 50 {
		t.Fatal("preference not saved")
	}
}

func TestAdminThrottle(t *testing.T) {
	b := adminTest(t)
	b.expect(t, "/admin", nil, 200)
	for range 5 {
		b.expect(t, "/admin/login", url.Values{"password": {strings.Repeat("a", 1025)}}, 401)
	}
	b.expect(t, "/admin/login", url.Values{"password": {testPassword}}, 429)
}

func TestDashboardDisabled(t *testing.T) {
	d := dashboardTest(t)
	first := queryFrom(d.proxy, testAddress, "blocked.test.", false)
	d.proxy.Config.Dashboard.Enabled = false
	web, dash, err := d.proxy.bindWeb(t.Context())
	if err != nil || dash != nil || web != nil {
		t.Fatal("disabled web service", err)
	}
	second := queryFrom(d.proxy, testAddress, "blocked.test.", false)
	if first.Rcode != second.Rcode || d.peers.snapshot(netip.MustParseAddr(testAddress)).Total != 1 {
		t.Fatal("dashboard changed DNS or collected while disabled")
	}
}

func TestAdminRoutes(t *testing.T) {
	b := adminTest(t)
	for _, path := range []string{"/", "/rules", "/admin/../admin", "/admin/unknown", "/admin/%72ules", "/health"} {
		b.expect(t, path, nil, 404)
	}
	b.expect(t, "/admin/edit", nil, 405)
	b.expect(t, "/admin/login", nil, 405)
	b.expect(t, "/admin/diagnostics", url.Values{}, 405)
	b.expect(t, "/admin", nil, 200)
	b.expect(t, "/admin/login", url.Values{"password": {testPassword}}, 303)
	b.expect(t, "/admin", nil, 200)
	b.expect(t, "/admin/edit", url.Values{"action": {"deny"}, "domain": {strings.Repeat("x", 9000)}}, 403)
	b.dash.auth = newAdminAuth(b.dash.auth.hash, time.Now)
	b.expect(t, "/admin/rules", nil, 401)
}
