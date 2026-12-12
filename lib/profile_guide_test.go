package lib

import (
	"fmt"
	"html"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/dryaf/dnsfilter/internal/policy"
)

func guideSession(t *testing.T) *browser {
	t.Helper()
	b := signedInBrowser(t)
	cfg := b.dash.proxy.Config
	cfg.Profiles.Enabled = true
	cfg.Resolvers["resolver_anti_malware"] = &Resolver{Addr: "127.0.0.1:53"}
	m, err := policy.NewWithProfiles(t.Context(), b.dash.db, policy.Defaults(), false, cfg.ProfileOptions())
	if err != nil {
		t.Fatal(err)
	}
	b.dash.proxy.manager.Store(m)
	return b
}

const profilePath = "/admin/profiles"

var draftPattern = regexp.MustCompile(`(?s)<textarea name="document"[^>]*>(.*?)</textarea>`)

func readDraft(t *testing.T, page string) string {
	t.Helper()
	m := draftPattern.FindStringSubmatch(page)
	if len(m) != 2 {
		t.Fatal("missing draft")
	}
	return html.UnescapeString(m[1])
}

func guidePost(t *testing.T, b *browser, doc, action string, code int, args ...string) string {
	t.Helper()
	f := url.Values{"revision": {fmt.Sprint(b.dash.proxy.manager.Load().Settings().Revision)}, "document": {doc}, "action": {action}, "editor": {"guided"}}
	for len(args) >= 2 {
		f.Add(args[0], args[1])
		args = args[2:]
	}
	return b.expect(t, profilePath, f, code)
}

func TestGuidedProfilesRoundTrip(t *testing.T) {
	b := guideSession(t)
	m := b.dash.proxy.manager.Load()
	start := m.Snapshot()
	page := b.expect(t, profilePath, nil, 200)
	doc := readDraft(t, page)
	step := func(action string, args ...string) string {
		t.Helper()
		page = guidePost(t, b, doc, action, 200, args...)
		doc = readDraft(t, page)
		if m.Snapshot() != start {
			t.Fatal("draft published", action)
		}
		return page
	}
	step("new")
	step("save-profile", "id", "family", "primary", "family", "ads", "inherit")
	step("save-assignment", "kind", "network", "address", "10.99.0.0/24", "profile", "family")
	step("save-rule", "target", "family", "decision", "deny", "domain", "games.example", "scope", "suffix", "ttl", "15m")
	step("revise")
	step("copy:family")
	step("save-profile", "target", "family", "copy", "yes", "id", "work", "primary", "malware", "ads", "inherit")
	step("save-assignment", "kind", "network", "address", "10.99.0.64/26", "profile", "work")
	step("save-assignment", "kind", "device", "address", "10.99.0.70", "profile", "default")
	step("save-assignment", "kind", "device", "address", "fd99::70", "profile", "work")
	step("toggle:work")
	before := doc
	step("yaml")
	step("guided")
	if before != doc || !strings.Contains(page, "fd99::70/128") || !strings.Contains(page, "Outside DNS access") {
		t.Fatal("guided round trip changed the policy or missed IPv6 warning")
	}
	step("toggle:work")
	step("remove-rule:work:0")
	step("preview")
	v, err := m.ReviewProfiles(doc)
	if err != nil {
		t.Fatal(err)
	}
	if v.Draft().Profiles[0].Rules[0].Expires < time.Now().Unix()+870 || len(v.Draft().Profiles[1].Rules) != 0 || len(v.Draft().Assignments) != 4 {
		t.Fatal("copy changed original profile or duplicated assignments")
	}
	if !strings.Contains(page, v.Checksum) || !strings.Contains(page, "Until ") {
		t.Fatal("expected matching CLI approval and UTC expiry")
	}
	step("test", "address", "10.99.0.8", "domain", "play.games.example")
	if !strings.Contains(page, "Blocked locally") || !strings.Contains(page, v.Checksum) {
		t.Fatal("test changed approval")
	}
	guidePost(t, b, doc, "apply", 303, "checksum", v.Checksum)
	verifyGuidedOverride(t, b, doc)
}

func verifyGuidedOverride(t *testing.T, b *browser, doc string) {
	t.Helper()
	m := b.dash.proxy.manager.Load()
	ip := netip.MustParseAddr("10.99.0.70")
	if m.Snapshot().Select(ip).ID != "default" {
		t.Fatal("expected exception")
	}
	removed := guidePost(t, b, doc, "remove-assignment:10.99.0.70/32", 200)
	page := guidePost(t, b, readDraft(t, removed), "test", 200, "address", ip.String())
	for _, want := range []string{"Saved · default", "Proposed · work", "10.99.0.64/26", "falls back to work"} {
		if !strings.Contains(page, want) {
			t.Error(want)
		}
	}
	if m.Snapshot().Select(ip).ID != "default" || b.dash.peers.prune() != 0 || b.dash.proxy.stats.snapshot().RequestsTotal != 0 {
		t.Fatal("trial affected live traffic")
	}
}

func TestGuidedValidation(t *testing.T) {
	b := guideSession(t)
	m := b.dash.proxy.manager.Load()
	old := m.Snapshot()
	doc := "profiles: [{id: work}]\nassignments: [{cidr: 10.99.0.0/24, profile: work}]"
	for _, tc := range []struct {
		action, want string
		args         []string
	}{
		{"delete:work", "Reassign", nil},
		{"save-profile", "unused ID", []string{"id", "work"}},
		{"save-profile", "active list", []string{"id", "other", "ads", "local"}},
		{"save-assignment", "already has", []string{"kind", "network", "address", "10.99.0.0/24", "profile", "work"}},
		{"save-assignment", "Entire 10.99.0.0/24", []string{"kind", "network", "address", "10.99.0.70/24", "profile", "work"}},
		{"save-assignment", "one IP", []string{"kind", "device", "address", "10.99.0.70/24", "profile", "work"}},
		{"save-rule", "Choose Allow", []string{"target", "work", "domain", "example.org", "scope", "exact"}},
		{"save-rule", "duration", []string{"target", "work", "domain", "example.org", "scope", "exact", "decision", "deny"}},
		{"remove-rule:work:-1", "Choose a rule", nil},
		{"test", "IPv4", []string{"address", "bad"}},
		{"test", "valid domain", []string{"address", "10.99.0.2", "domain", "bad"}},
	} {
		page := guidePost(t, b, doc, tc.action, 422, tc.args...)
		if !strings.Contains(page, tc.want) || m.Snapshot() != old || strings.Contains(page, ">Apply changes<") {
			t.Errorf("%s: expected %q", tc.action, tc.want)
		}
	}
	page := guidePost(t, b, doc, "choose:10.99.0.70/32", 200, "kind", "network", "address", "10.99.0.70/24", "profile", "default")
	if !strings.Contains(readDraft(t, page), "10.99.0.70/32") {
		t.Fatal("single host choice missing")
	}
	page = guidePost(t, b, doc, "test", 200, "address", "10.99.1.8", "domain", "invalid")
	if !strings.Contains(page, "DNS access refused") || strings.Contains(page, "Winning prefix") {
		t.Fatal("refusal must precede lookup")
	}
	page = guidePost(t, b, doc, "save-rule", 200, "target", "work", "domain", "example.org", "scope", "exact", "decision", "allow", "permanent", "yes")
	if !strings.Contains(page, "Allow · Permanent") {
		t.Fatal("missing confirmation")
	}
}

func TestGuidedNetworks(t *testing.T) {
	doc := policy.ProfileSet{Profiles: []policy.Profile{{ID: "paused", Disabled: true}}, Assignments: []policy.Assignment{
		{CIDR: "10.99.0.0/24", Profile: "paused"}, {CIDR: "10.99.0.0/25", Profile: "default"},
		{CIDR: "10.99.0.128/26", Profile: "default"}, {CIDR: "10.99.0.192/26", Profile: "default"},
		{CIDR: "fd99::/64", Profile: "default"}, {CIDR: "fd99::4/128", Profile: "default"},
	}}
	allowed := []netip.Prefix{netip.MustParsePrefix("10.99.0.0/26"), netip.MustParsePrefix("10.99.0.64/26")}
	rows := networkRows(doc, allowed)
	if !rows[0].Shadowed || !rows[0].Disabled || !strings.Contains(rows[0].Warning, "Partly") || rows[1].Warning != "" || rows[1].Fallback != "default" || rows[4].Shadowed || rows[5].Parent != "fd99::/64" {
		t.Fatal(rows)
	}
}

func TestPrivateEventEvidenceSurvivesEdits(t *testing.T) {
	h := routedPolicy(t)
	h.answer(familyPeer, "home.test", false, dns.RcodeNameError)
	h.answer(familyPeer, "alias.test", true, dns.RcodeNameError)
	h.answer(workPeer, "private.work.test", true, dns.RcodeNameError)
	h.apply("profiles: []\nassignments: []")
	d := &dashboard{proxy: h.filter, peers: h.filter.peers.Load()}
	page := personalRequest(d, familyPeer, "GET", "/").Body.String()
	for _, want := range []string{"Why was this blocked?", "rule for your network", "DNS alias", "matched a blocklist"} {
		if !strings.Contains(page, want) {
			t.Error(want)
		}
	}
	for _, s := range []string{"private.work.test", "target.test", "10.99.0.0/24", "10.99.0.11"} {
		if strings.Contains(page, s) {
			t.Error("disclosed", s)
		}
	}
	if strings.Contains(personalRequest(d, workPeer, "GET", "/").Body.String(), "DNS alias") {
		t.Fatal("cross-peer evidence")
	}
}

func TestDraftUsesGatewayPrecedence(t *testing.T) {
	b := signedInBrowser(t)
	h := routedPolicy(t)
	h.edit("deny example.test exact")
	h.edit("allow exception.test exact")
	b.dash.proxy.Config.Resolvers = h.filter.Config.Resolvers
	b.dash.proxy.Config.Profiles.Enabled = true
	b.dash.proxy.Config.Whitelist = h.filter.Config.Whitelist
	b.dash.proxy.manager.Store(h.manager)
	original := h.manager.Snapshot()
	raw, err := original.Profiles().YAML()
	if err != nil {
		t.Fatal(err)
	}
	page := guidePost(t, b, raw, "edit:home", 200)
	if !strings.Contains(page, `name="lists" value="ads" checked`) {
		t.Fatal("missing selected feed")
	}
	for name, want := range map[string]string{
		"example.test":   "Global exact rule",
		"exception.test": "Ad filtering skipped",
		"home.test":      "Profile exact rule",
		"safe.ad.test":   "YAML whitelist",
		"ad.test":        "Matching lists · ads",
		"unknown.test":   "Upstream replies and aliases are unknown",
	} {
		page = guidePost(t, b, raw, "test", 200, "address", familyPeer, "domain", name)
		if strings.Count(page, want) != 2 {
			t.Error(name, want)
		}
	}
	if original != h.manager.Snapshot() || b.dash.peers.prune() != 0 || h.primary.Load()+h.ads.Load()+h.unfiltered.Load() != 0 {
		t.Fatal("trial must be isolated")
	}
}

func TestGuidedExpiredDraft(t *testing.T) {
	b := guideSession(t)
	m := b.dash.proxy.manager.Load()
	raw := "profiles: [{id: work, rules: [{domain: x.test, action: deny, scope: exact, expires_unix: 1}]}]\nassignments: []"
	v, err := m.PreviewProfiles(raw)
	if err != nil {
		t.Fatal(err)
	}
	page := guidePost(t, b, raw, "preview", 422)
	if strings.Contains(page, ">Apply changes<") || !strings.Contains(page, "expired in work") {
		t.Fatal("offered an expired rule for approval")
	}
	page = guidePost(t, b, raw, "apply", 422, "checksum", v.Checksum)
	if !strings.Contains(page, "remove-rule:work:0") || m.Settings().Revision != v.Revision {
		t.Fatal("need a correctable draft")
	}
	page = guidePost(t, b, readDraft(t, page), "remove-rule:work:0", 200)
	if strings.Contains(readDraft(t, page), "x.test") {
		t.Fatal("expired rule still present")
	}
}

func TestPrivateEvidenceConfidence(t *testing.T) {
	d := dashboardTest(t)
	for _, ip := range []string{"10.99.0.2", "10.99.0.3"} {
		queryFrom(d.proxy, ip, "shared.test.", false)
		body := personalRequest(d, ip, "GET", "/").Body.String()
		if !strings.Contains(body, "explicitly reported filtering") || !strings.Contains(body, "EDE 17") || strings.Contains(body, "private-EDE-text") {
			t.Fatal("missing or unsafe upstream evidence")
		}
	}
	ip := netip.MustParseAddr("10.99.0.4")
	d.peers.record(ip, "maybe.test.", decision{outcome: inferred, source: "ads", matches: []string{"ads"}})
	d.peers.record(ip, "never.test.", decision{outcome: failure})
	body := personalRequest(d, ip.String(), "GET", "/").Body.String()
	if !strings.Contains(body, "Possible block") || !strings.Contains(body, "reason is uncertain") || strings.Contains(body, "never.test") {
		t.Fatal("failed to distinguish inference from failure")
	}
}

func TestStaleGuidedForm(t *testing.T) {
	b := guideSession(t)
	m := b.dash.proxy.manager.Load()
	rev := m.Settings().Revision
	f := url.Values{"revision": {fmt.Sprint(rev)}, "document": {"profiles: [{id: work}]\nassignments: []"}, "action": {"save-assignment"}, "profile": {"work"}, "kind": {"device"}, "address": {"bad-address"}}
	if _, err := m.Execute(t.Context(), []string{"deny", "outside.test", "exact"}); err != nil {
		t.Fatal(err)
	}
	page := b.expect(t, profilePath, f, 409)
	if !strings.Contains(page, "bad-address") || !strings.Contains(page, "policy also changed") {
		t.Fatal("lost invalid fields")
	}
	f.Set("address", "10.99.0.70")
	page = b.expect(t, profilePath, f, 409)
	if !strings.Contains(page, "Review again") || !strings.Contains(readDraft(t, page), "10.99.0.70/32") || len(m.Snapshot().Profiles().Assignments) != 0 {
		t.Fatal("stale edit should be recoverable without committing")
	}
}
