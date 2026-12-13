package lib

import (
	"fmt"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/dryaf/dnsfilter/internal/storage"
)

func personalPost(d *dashboard, ip, path, origin string, form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "http://10.99.0.1"+path, strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", origin)
	r.RemoteAddr = ip + ":1234"
	w := httptest.NewRecorder()
	d.handler(false).ServeHTTP(w, r)
	return w
}

func TestPrivateSearchAndRequest(t *testing.T) {
	b := signedInBrowser(t)
	d := b.dash
	const origin = "http://10.99.0.1"
	queryFrom(d.proxy, familyPeer, "sensitive.test.", false)
	queryFrom(d.proxy, workPeer, "hidden.test.", false)
	d.peers.record(netip.MustParseAddr(familyPeer), "maybe.test.", decision{outcome: inferred, source: "ads"})
	form := url.Values{"search": {"SENS"}, "kind": {"confirmed"}}
	w := personalPost(d, familyPeer, "/search", origin, form)
	body := w.Body.String()
	if w.Code != 200 || !strings.Contains(body, "sensitive.test") || strings.Contains(body, "maybe.test") || strings.Contains(body, "hidden.test") || strings.Contains(body, "/admin") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(body)
	}
	token := regexp.MustCompile(`name="token" value="([^"]+)"`).FindStringSubmatch(body)
	if len(token) != 2 {
		t.Fatal("missing share token")
	}
	form.Set("kind", "inferred")
	if !strings.Contains(personalPost(d, familyPeer, "/search", origin, form).Body.String(), "No matching blocks") {
		t.Error("wrong type filter")
	}
	if strings.Contains(b.expect(t, "/admin/requests", nil, 200), "sensitive.test") {
		t.Error("search shared a domain")
	}
	checkExceptionInbox(t, b, origin, token[1])
}

func checkExceptionInbox(t *testing.T, b *browser, origin, token string) {
	t.Helper()
	d := b.dash
	form := url.Values{"token": {token}, "domain": {"forged.test"}}
	for _, tc := range []struct {
		ip, origin string
		code       int
	}{
		{familyPeer, "http://elsewhere.test", 403}, {workPeer, origin, 409}, {familyPeer, origin, 303}, {familyPeer, origin, 409},
	} {
		if w := personalPost(d, tc.ip, "/request", tc.origin, form); w.Code != tc.code {
			t.Fatalf("share %v returned %d", tc, w.Code)
		}
	}
	if !strings.Contains(personalRequest(d, familyPeer, "GET", "/").Body.String(), "Request sent") {
		t.Error("missing confirmation")
	}
	if strings.Contains(b.expect(t, "/admin", nil, 200), "sensitive.test") {
		t.Error("domain on overview")
	}
	page := b.expect(t, "/admin/requests", nil, 200)
	if !strings.Contains(page, "sensitive.test") || len(d.proxy.manager.Load().Rules()) != 0 {
		t.Fatal(page)
	}
	for _, secret := range []string{"maybe.test", "hidden.test", "forged.test", familyPeer, workPeer, "Family filter"} {
		if strings.Contains(page, secret) {
			t.Error("exposed", secret)
		}
	}
	b.expect(t, "/admin/edit", url.Values{"action": {"dismiss"}, "revision": {"1"}, "token": {token}}, 303)
	if len(d.peers.pending()) != 0 {
		t.Error("dismiss failed")
	}
}

func TestRequestRetention(t *testing.T) {
	d := dashboardTest(t)
	s := d.peers
	cfg := &d.proxy.Config.Dashboard
	cfg.MaxClients = 1
	cfg.HistorySize = 4
	now := time.Now()
	s.now = func() time.Time { return now }
	ip := netip.MustParseAddr(familyPeer)
	block := func(ip netip.Addr) string {
		s.record(ip, "blocked.test.", decision{outcome: confirmed})
		return s.snapshot(ip).Events[0].Token
	}
	if block(ip) != "" || s.share(ip, "") {
		t.Fatal("requests enabled without admin")
	}
	cfg.Admin.Enabled = true
	for range 3 {
		if !s.share(ip, block(ip)) {
			t.Fatal("share failed")
		}
	}
	if s.share(ip, block(ip)) {
		t.Error("unbounded requests")
	}
	block(ip)
	if len(s.pending()) != 2 {
		t.Error("evicted event survived")
	}
	now = now.Add(cfg.HistoryTTL)
	if len(s.pending()) != 0 || s.snapshot(ip).Total != 6 {
		t.Error("wrong expiry")
	}
	if !s.share(ip, block(ip)) {
		t.Fatal("still at limit")
	}
	block(netip.MustParseAddr(workPeer))
	if len(s.pending()) != 0 {
		t.Error("evicted peer survived")
	}
}

func TestActivityWindows(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 15, 0, 0, time.UTC)
	var ring activityRing
	ring.record(now.Add(-24*time.Hour), confirmed)
	ring.record(now.Add(-23*time.Hour), inferred)
	ring.record(now, confirmed)
	ring.record(now, failure)
	chart := ring.chart(now)
	if chart.Peak != 2 || len(chart.Bars) != 24 || chart.Bars[0].Inferred != 1 || chart.Bars[23].BlockHeight != 50 || chart.Bars[22].Requests != 0 {
		t.Fatalf("unexpected chart %+v", chart)
	}
	if ring.chart(now.Add(24*time.Hour)).Peak != 0 {
		t.Error("stale chart")
	}
	weekly := weeklyChart(now, []storage.Hour{{Start: now.Add(-6 * 24 * time.Hour).Unix(), Outcome: confirmed, Count: 3}, {Start: now.Unix(), Outcome: inferred, Count: 2}})
	if weekly.Peak != 3 || weekly.Bars[0].Confirmed != 3 || weekly.Bars[6].Inferred != 2 {
		t.Fatal(weekly)
	}
}

func TestDashboardActivityAndResolvers(t *testing.T) {
	b := signedInBrowser(t)
	d := b.dash
	d.proxy.Config.Statistics.Hourly = true
	queryFrom(d.proxy, workPeer, "private.test.", false)
	queryFrom(d.proxy, familyPeer, "private.test.", false)
	now := time.Now()
	events := make([]storage.Event, 60)
	for i := range events {
		events[i] = storage.Event{At: now.Unix(), Source: fmt.Sprintf("list:feed%d", i), Outcome: confirmed}
	}
	if err := d.db.Flush(t.Context(), events, now); err != nil {
		t.Fatal(err)
	}
	page := b.expect(t, "/admin", nil, 200)
	for _, want := range []string{"2 requests · 2 confirmed", "Last 7 days", "60 requests · 60 confirmed"} {
		if !strings.Contains(page, want) {
			t.Error("missing", want)
		}
	}
	if strings.Contains(page, "private.test") {
		t.Fatal("name in chart")
	}
	diag := b.expect(t, "/admin/diagnostics", nil, 200)
	if !strings.Contains(diag, "0 / 1") || strings.Contains(diag, "private-resolver.test") {
		t.Error("expected one exchange without exposing endpoint")
	}
	var window exchangeWindow
	for range 64 {
		window.add(true, time.Second)
	}
	for i := 1; i <= 60; i++ {
		window.add(false, time.Duration(i)*time.Millisecond)
	}
	if p := window.performance(); p.Samples != 64 || p.Failures != 4 || p.P50 != 30 || p.P95 != 57 {
		t.Error(p)
	}
}

func TestDashboardHistoryUndo(t *testing.T) {
	b := signedInBrowser(t)
	m := b.dash.proxy.manager.Load()
	rev := func() string { return fmt.Sprint(m.Settings().Revision) }
	v, err := m.PreviewProfiles("profiles: [{id: work}]\nassignments: []")
	if err != nil {
		t.Fatal(err)
	}
	b.expect(t, "/admin/profiles", url.Values{"action": {"apply"}, "document": {v.Document}, "checksum": {v.Checksum}, "revision": {rev()}}, 303)
	undo := url.Values{"action": {"undo-change"}, "revision": {rev()}, "document": {"forged"}}
	page := b.expect(t, "/admin/history", nil, 200)
	if !strings.Contains(page, "Undo revision") || !strings.Contains(page, "Applied profiles") {
		t.Fatal(page)
	}
	other := &browser{dash: b.dash, ip: b.ip, origin: b.origin}
	other.expect(t, "/admin", nil, 200)
	other.expect(t, "/admin/login", url.Values{"password": {testPassword}}, 303)
	if strings.Contains(other.expect(t, "/admin/history", nil, 200), "Undo revision") {
		t.Error("cross-session undo")
	}
	other.expect(t, "/admin/edit", undo, 409)
	b.expect(t, "/admin/edit", undo, 303)
	if len(m.Snapshot().Profiles().Profiles) != 0 {
		t.Error("profile undo failed")
	}
	b.expect(t, "/admin/edit", undo, 409)
	old := m.Settings().HistoryRows
	b.expect(t, "/admin/edit", url.Values{"action": {"history"}, "rows": {"50"}, "revision": {rev()}}, 303)
	undo.Set("revision", rev())
	b.expect(t, "/admin/edit", undo, 303)
	if m.Settings().HistoryRows != old {
		t.Error("history preference undo failed")
	}
	b.expect(t, "/admin/edit", url.Values{"action": {"history"}, "rows": {"10"}, "revision": {rev()}}, 303)
	undo.Set("revision", rev())
	if _, err := m.Execute(t.Context(), []string{"deny", "later.test", "exact"}); err != nil {
		t.Fatal(err)
	}
	b.expect(t, "/admin/edit", undo, 409)
	if strings.Contains(b.expect(t, "/admin/history", nil, 200), "Undo revision") {
		t.Error("stale undo offered")
	}
}

func TestDashboardListUndo(t *testing.T) {
	b := signedInBrowser(t)
	h := setupPolicy(t)
	b.dash.proxy.manager.Store(h.manager)
	edit := func(action string) {
		b.expect(t, "/admin/edit", url.Values{"action": {action}, "name": {"ads"}, "revision": {fmt.Sprint(h.manager.Settings().Revision)}}, 303)
	}
	edit("enable-profiles")
	edit("disable")
	edit("enable")
	edit("undo-change")
	if s := h.manager.Sources()[0]; s.Enabled || !s.ProfilesOnly {
		t.Fatal("did not restore disabled scope", s)
	}
}
