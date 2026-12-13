package lib

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/dryaf/dnsfilter/internal/policy"
)

const familyPeer = "10.99.0.10"
const workPeer = "10.99.0.11"
const networks = `profiles:
- id: home
  primary: malware
  ads: local
  lists: [ads]
  rules:
    - {domain: home.test, scope: exact, action: deny}
    - {domain: exception.test, scope: exact, action: allow}
    - {domain: safe.ad.test, scope: exact, action: deny}
- id: work
  primary: unfiltered
  ads: off
  rules:
    - {domain: work.test, scope: suffix, action: deny}
    - {domain: home.test, scope: suffix, action: allow}
assignments:
- {cidr: 10.99.0.0/24, profile: home}
- {cidr: 10.99.0.11/32, profile: work}
- {cidr: 'fd99::10/128', profile: work}
- {cidr: 192.0.2.0/24, profile: work}
`

func (h *policyHarness) apply(raw string) {
	h.t.Helper()
	v, err := h.manager.PreviewProfiles(raw)
	if err != nil {
		h.t.Fatal(err)
	}
	if err = h.manager.ApplyProfiles(h.t.Context(), raw, v.Revision, v.Checksum); err != nil {
		h.t.Fatal(err)
	}
}

func routedPolicy(t *testing.T) *policyHarness {
	t.Helper()
	h := setupPolicy(t)
	cfg := h.filter.Config
	cfg.AllowedClients = []string{"10.99.0.0/24", "fd99::/64"}
	cfg.Dashboard = dashboardDefaults()
	cfg.Dashboard.Enabled = true
	cfg.Dashboard.ListenAddr = "10.99.0.1:80"
	if err := cfg.validateAccess(); err != nil {
		t.Fatal(err)
	}
	h.filter.peers.Store(newPeerStore(cfg, h.filter.now))
	h.apply(networks)
	return h
}

func (h *policyHarness) answer(ip, name string, tcp bool, code int) *dns.Msg {
	h.t.Helper()
	reply := queryFrom(h.filter, ip, name+".", tcp)
	if reply == nil || reply.Rcode != code {
		h.t.Fatalf("%s %s expected %d, got %v", ip, name, code, reply)
	}
	return reply
}

func TestProfileOppositeAnswers(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		h := routedPolicy(t)
		for round := range 4 {
			for _, ip := range []string{familyPeer, workPeer} {
				if reverse {
					if ip == familyPeer {
						ip = workPeer
					} else {
						ip = familyPeer
					}
				}
				deny, allow := dns.RcodeNameError, dns.RcodeSuccess
				if ip == workPeer {
					deny, allow = allow, deny
				}
				h.answer(ip, "home.test", round%2 == 0, deny)
				h.answer(ip, "a.work.test", round%2 == 1, allow)
				h.answer(ip, "alias.test", round%2 == 0, deny)
				h.answer(ip, "ad.test", round%2 == 1, deny)
			}
		}
		checkProfileHistory(t, h)
		h.answer("::ffff:10.99.0.11", "home.test", false, dns.RcodeSuccess)
		h.answer("fd99::10", "home.test", true, dns.RcodeSuccess)
		h.answer("fd99::11", "ad.test", false, dns.RcodeNameError)
		h.answer("192.0.2.2", "home.test", false, dns.RcodeRefused)
	}
}

func checkProfileHistory(t *testing.T, h *policyHarness) {
	t.Helper()
	peers := h.filter.peers.Load()
	home := peers.snapshot(netip.MustParseAddr(familyPeer))
	work := peers.snapshot(netip.MustParseAddr(workPeer))
	if home.Total != 16 || home.Confirmed != 12 || home.Filters["Profile rule"] != 4 || home.Filters["ads"] != 8 {
		t.Fatal(home)
	}
	if work.Total != 16 || work.Confirmed != 4 || work.Filters["Profile rule"] != 4 {
		t.Fatal(work)
	}
	for _, event := range work.Events {
		if event.Domain != "a.work.test" {
			t.Fatal("cross-peer history", event)
		}
	}
}

func TestProfilePrecedenceAndTTL(t *testing.T) {
	h := routedPolicy(t)
	h.edit("deny exception.test suffix")
	h.edit("allow work.test suffix")
	h.edit("deny safe.ad.test exact")
	h.answer(familyPeer, "exception.test", true, dns.RcodeNameError)
	h.answer(workPeer, "a.work.test", false, dns.RcodeSuccess)
	h.answer(familyPeer, "safe.ad.test", false, dns.RcodeSuccess)
	if h.unfiltered.Load() != 2 || h.primary.Load() != 0 || h.ads.Load() != 0 {
		t.Fatal("unexpected upstream path")
	}
	expiry := time.Now().Unix() + 30
	doc := strings.Replace(networks, "- {domain: home.test, scope: exact, action: deny}", fmt.Sprintf("- {domain: home.test, scope: exact, action: deny, expires_unix: %d}\n    - {domain: target.test, scope: exact, action: allow, expires_unix: %d}", expiry, expiry), 1)
	h.apply(doc)
	if r := h.answer(familyPeer, "home.test", true, dns.RcodeNameError); r.Ns[0].(*dns.SOA).Minttl > 30 {
		t.Fatal("deny TTL")
	}
	for range 2 {
		r := h.answer(familyPeer, "alias.test", false, dns.RcodeSuccess)
		if r.Answer[0].Header().Ttl > 30 || r.Answer[1].Header().Ttl > 30 {
			t.Fatal("allow TTL")
		}
	}
	h.filter.Cache.now = func() time.Time { return time.Unix(expiry, 0) }
	h.answer(familyPeer, "alias.test", false, dns.RcodeNameError)
	h.answer(familyPeer, "home.test", true, dns.RcodeSuccess)
}

func TestProfileCacheAndResolverAttribution(t *testing.T) {
	h := routedPolicy(t)
	h.filter.Config.Resolvers["resolver_anti_malware"].dnsClient = &mockDNSClient{Handler: func(q *dns.Msg) (*dns.Msg, error) {
		h.primary.Add(1)
		// A confirmed primary block may cancel ads before it runs. Use an
		// ordinary NXDOMAIN for the lookup that checks ads participation.
		if q.Question[0].Name == "ad.test." {
			return negative(q, 0), nil
		}
		return negative(q, 17), nil
	}}
	for range 3 {
		h.answer(workPeer, "shared.test", true, dns.RcodeSuccess)
		h.answer(familyPeer, "shared.test", false, dns.RcodeNameError)
	}
	if h.primary.Load() != 1 || h.unfiltered.Load() != 1 || h.ads.Load() != 0 {
		t.Fatal("cache or ad selection")
	}
	v := h.filter.peers.Load().snapshot(netip.MustParseAddr(familyPeer))
	if v.Filters["Malware filter"] != 3 {
		t.Fatal(v)
	}
	h.apply(strings.Replace(networks, "primary: malware", "primary: unfiltered", 1))
	h.answer(familyPeer, "shared.test", false, dns.RcodeSuccess)
	h.answer(workPeer, "shared.test", true, dns.RcodeSuccess)
	if h.unfiltered.Load() != 2 {
		t.Fatal("unaffected profile missed or changed generation hit")
	}
	h.apply(strings.Replace(networks, "ads: local\n  lists: [ads]", "ads: upstream", 1))
	h.answer(familyPeer, "ad.test", true, dns.RcodeNameError)
	if h.ads.Load() != 1 {
		t.Fatal("upstream profile skipped ads")
	}
}

func TestProfileConcurrentPublication(t *testing.T) {
	h := routedPolicy(t)
	// Atomically swap both assignments and opposing rules. Every valid
	// snapshot still blocks home and permits work for this name.
	const first = `profiles:
 - {id: a, rules: [{domain: switch.test, action: deny, scope: exact}]}
 - {id: b, ads: off}
assignments:
 - {cidr: 10.99.0.10/32, profile: a}
 - {cidr: 10.99.0.11/32, profile: b}
`
	second := strings.NewReplacer("id: a", "id: b", "id: b", "id: a", "profile: a", "profile: b", "profile: b", "profile: a").Replace(first)
	h.apply(first)
	var wg sync.WaitGroup
	var invalid atomic.Int32
	ctx, cancel := context.WithCancel(t.Context())
	defer wg.Wait()
	defer cancel()
	var started sync.WaitGroup
	for i := range 6 {
		started.Add(1)
		wg.Go(func() {
			started.Done()
			for ctx.Err() == nil {
				a := queryFrom(h.filter, familyPeer, "switch.test.", i%2 == 0)
				b := queryFrom(h.filter, workPeer, "switch.test.", i%2 != 0)
				if a.Rcode != dns.RcodeNameError || b.Rcode != dns.RcodeSuccess {
					invalid.Add(1)
				}
			}
		})
	}
	started.Wait()
	for range 8 {
		h.apply(second)
		h.apply(first)
	}
	cancel()
	wg.Wait()
	if invalid.Load() != 0 {
		t.Fatal("partial snapshot published")
	}
}

func TestProfileAdmin(t *testing.T) {
	b := adminTest(t)
	cfg := b.dash.proxy.Config
	cfg.Profiles.Enabled = true
	m, err := policy.NewWithProfiles(t.Context(), b.dash.db, policy.Defaults(), false, cfg.ProfileOptions())
	if err != nil {
		t.Fatal(err)
	}
	b.dash.proxy.manager.Store(m)
	b.expect(t, "/admin/profiles", nil, 401)
	b.expect(t, "/admin", nil, 200)
	b.expect(t, "/admin/login", url.Values{"password": {testPassword}}, 303)
	b.expect(t, "/admin/profiles", nil, 200)
	raw := `profiles:
- id: study
  primary: family
  rules: [{domain: study.test, scope: suffix, action: deny}]
assignments: [{cidr: 10.99.0.0/24, profile: study}]
`
	form := url.Values{"document": {raw}, "revision": {strconv.FormatInt(m.Settings().Revision, 10)}, "action": {"preview"}}
	page := b.expect(t, "/admin/profiles", form, 200)
	checksum := regexp.MustCompile(`name="checksum" value="([a-f0-9]+)"`).FindStringSubmatch(page)
	if len(checksum) != 2 || len(m.Snapshot().Profiles().Profiles) != 0 {
		t.Fatal(page)
	}
	form.Set("checksum", checksum[1])
	form.Set("action", "apply")
	b.expect(t, "/admin/profiles", form, 303)
	b.expect(t, "/admin/profiles", form, 409)
	checkProfileDiagnostics(t, b)
}

func checkProfileDiagnostics(t *testing.T, b *browser) {
	t.Helper()
	form := url.Values{"address": {workPeer}, "domain": {"sub.study.test"}}
	result := b.expect(t, "/admin/diagnose", form, 200)
	for _, want := range []string{"<b>study</b>", "10.99.0.0/24", "Profile suffix rule for study.test", "resolver_anti_porn"} {
		if !strings.Contains(result, want) {
			t.Fatalf("missing %s: %s", want, result)
		}
	}
	form.Set("address", "192.0.2.9")
	if !strings.Contains(b.expect(t, "/admin/diagnose", form, 200), "DNS access refused") {
		t.Fatal("ACL bypass")
	}
	if b.dash.peers.prune() != 0 || b.dash.proxy.stats.snapshot().RequestsTotal != 0 {
		t.Fatal("diagnosis generated traffic")
	}
	b.ip = workPeer
	b.expect(t, "/admin/profiles", nil, 403)
	w := personalRequest(b.dash, b.ip, "GET", "/admin/profiles")
	if w.Code != 404 {
		t.Fatal("HTTP profile management enabled")
	}
}

func TestProfileListIsolation(t *testing.T) {
	h := routedPolicy(t)
	h.edit("add second domains file:list")
	h.edit("refresh second")
	h.edit("enable second")
	h.apply(strings.Replace(networks, "ads: off", "ads: hybrid\n  lists: [second]", 1))
	h.answer(workPeer, "x.ad.test", true, dns.RcodeSuccess)
	h.answer(workPeer, "ad.test", true, dns.RcodeNameError)
	h.answer(familyPeer, "x.ad.test", false, dns.RcodeNameError)
	if h.ads.Load() != 1 {
		t.Fatal("hybrid must check upstream on a local miss")
	}
	got := h.filter.peers.Load().snapshot(netip.MustParseAddr(workPeer))
	if got.Filters["second"] != 1 || got.Filters["ads"] != 0 {
		t.Fatal(got)
	}
	h.apply(strings.Replace(networks, "lists: [ads]", "lists: [second]", 1))
	h.answer(familyPeer, "x.ad.test", false, dns.RcodeSuccess)
}

func TestProfileInFlightAlias(t *testing.T) {
	h := routedPolicy(t)
	entered, release := make(chan struct{}), make(chan struct{})
	orig := h.filter.Config.Resolvers["resolver_anti_malware"].dnsClient.(*mockDNSClient)
	var once sync.Once
	h.filter.Config.Resolvers["resolver_anti_malware"].dnsClient = &mockDNSClient{Handler: func(q *dns.Msg) (*dns.Msg, error) {
		once.Do(func() { close(entered); <-release })
		return orig.Handler(q)
	}}
	reply := make(chan *dns.Msg, 1)
	go func() { reply <- queryFrom(h.filter, familyPeer, "alias.test.", false) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("upstream not reached")
	}
	h.apply(strings.Replace(networks, "ads: local\n  lists: [ads]", "ads: off", 1))
	close(release)
	if msg := <-reply; msg.Rcode != dns.RcodeNameError {
		t.Fatal("in-flight CNAME used newer profile")
	}
	h.answer(familyPeer, "alias.test", true, dns.RcodeSuccess)
}

func TestProfileFormRecovery(t *testing.T) {
	b := adminTest(t)
	b.expect(t, "/admin", nil, 200)
	b.expect(t, "/admin/login", url.Values{"password": {testPassword}}, 303)
	b.expect(t, "/admin/profiles", nil, 200)
	form := url.Values{"document": {"profiles: []\nassignments: []\n# <script>\nunknown: true"}, "revision": {fmt.Sprint(b.dash.proxy.manager.Load().Settings().Revision)}, "action": {"preview"}}
	page := b.expect(t, "/admin/profiles", form, 422)
	if !strings.Contains(page, "unknown: true") || strings.Contains(page, "<script>") {
		t.Fatal("draft lost or unescaped")
	}
	form.Set("document", "profiles: []\nassignments: []")
	form.Set("action", "revise")
	b.expect(t, "/admin/profiles", form, 200)
	b.csrf = "bad"
	b.expect(t, "/admin/profiles", form, 403)
}

func TestProfileOnlyFeedDNS(t *testing.T) {
	h := routedPolicy(t)
	const unassigned = "fd99::11"
	doc := strings.Replace(networks, "ads: off", "ads: inherit", 1)
	h.apply(doc)
	if err := os.WriteFile(filepath.Join(h.filter.Config.Blocklists.ImportDir, "extra"), []byte("extra.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h.edit("add extra domains file:extra")
	h.edit("refresh extra")
	h.edit("enable-profiles extra")
	for _, ip := range []string{unassigned, workPeer, familyPeer} {
		h.answer(ip, "extra.test", false, dns.RcodeSuccess)
	}
	h.apply(strings.Replace(doc, "lists: [ads]", "lists: [ads,extra]", 1))
	for _, tcp := range []bool{true, false} {
		h.answer(familyPeer, "extra.test", tcp, dns.RcodeNameError)
		for _, ip := range []string{unassigned, workPeer} {
			h.answer(ip, "extra.test", tcp, dns.RcodeSuccess)
			h.answer(ip, "ad.test", tcp, dns.RcodeNameError)
		}
	}
	h.apply("profiles: []\nassignments: []")
	h.answer(familyPeer, "extra.test", false, dns.RcodeSuccess)
	h.edit("enable extra")
	h.answer(unassigned, "extra.test", true, dns.RcodeNameError)
	h.edit("enable-profiles extra")
	h.answer(unassigned, "extra.test", true, dns.RcodeSuccess)
}

func TestProfileApprovalBindsGateway(t *testing.T) {
	cfg := routedPolicy(t).filter.Config
	store := statsStore(t)
	restart := func(t *testing.T, c *Config) *policy.Manager {
		t.Helper()
		m, err := policy.NewWithProfiles(t.Context(), store, c.Blocklists, false, c.ProfileOptions())
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	v, err := restart(t, cfg).PreviewProfiles("profiles: [{id: work}]\nassignments: [{profile: work, cidr: 10.99.0.0/24}]")
	if err != nil {
		t.Fatal(err)
	}
	for label, change := range map[string]func(*Config){
		"resolver": func(c *Config) {
			c.Resolvers = maps.Clone(c.Resolvers)
			c.Resolvers["resolver_anti_malware"] = &Resolver{Addr: "192.0.2.1:53", Protocol: "udp"}
		},
		"primary":   func(c *Config) { c.FilterMalware = false },
		"ads":       func(c *Config) { c.FilterAds = false },
		"mode":      func(c *Config) { c.Blocklists.Mode = "local" },
		"block TTL": func(c *Config) { c.Blocklists.BlockTTL += time.Second },
		"whitelist": func(c *Config) { c.Whitelist = []string{"home.test."} },
		"clients":   func(c *Config) { c.AllowedClients = []string{"10.2.0.0/16"} },
	} {
		t.Run(label, func(t *testing.T) {
			c := *cfg
			change(&c)
			m := restart(t, &c)
			if err := m.ApplyProfiles(t.Context(), v.Document, v.Revision, v.Checksum); !errors.Is(err, policy.ErrConflict) {
				t.Fatal("stale approval after configuration change", err)
			}
		})
	}
	if err = restart(t, cfg).ApplyProfiles(t.Context(), v.Document, v.Revision, v.Checksum); err != nil {
		t.Fatal("unchanged context rejected", err)
	}
}

func TestProfileBrowserLineEndings(t *testing.T) {
	b := adminTest(t)
	b.expect(t, "/admin", nil, 200)
	b.expect(t, "/admin/login", url.Values{"password": {testPassword}}, 303)
	b.expect(t, "/admin/profiles", nil, 200)
	m := b.dash.proxy.manager.Load()
	var draft strings.Builder
	draft.WriteString("profiles: []\r\nassignments:\r\n")
	for i := range 1345 {
		fmt.Fprintf(&draft, "- {cidr: 10.1.%d.%d/32, profile: default}\r\n", i/256, i%256)
	}
	form := url.Values{"document": {draft.String()}, "revision": {fmt.Sprint(m.Settings().Revision)}, "action": {"preview"}}
	page := b.expect(t, "/admin/profiles", form, 200)
	checksum := regexp.MustCompile(`name="checksum" value="([a-f0-9]+)"`).FindStringSubmatch(page)
	doc := regexp.MustCompile(`(?s)<textarea[^>]*>(.*?)</textarea>`).FindStringSubmatch(page)
	if len(doc) != 2 || len(checksum) != 2 {
		t.Fatal("missing review fields")
	}
	wire := strings.ReplaceAll(doc[1], "\n", "\r\n")
	if len(wire) <= policy.MaxProfileBytes || len(doc[1]) > policy.MaxProfileBytes {
		t.Fatal("fixture no longer crosses size boundary")
	}
	form.Set("document", wire)
	form.Set("checksum", checksum[1])
	form.Set("action", "apply")
	b.expect(t, "/admin/profiles", form, 303)
	if len(m.Snapshot().Profiles().Assignments) != 1345 {
		t.Fatal("large document not applied intact")
	}
	form.Set("revision", fmt.Sprint(m.Settings().Revision))
	form.Set("action", "preview")
	form.Set("document", wire+strings.Repeat(" ", policy.MaxProfileBytes-len(doc[1])+1))
	b.expect(t, "/admin/profiles", form, 422)
}

func TestProfileOnlyFeedAdmin(t *testing.T) {
	b := adminTest(t)
	cfg := policy.Defaults()
	cfg.ImportDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(cfg.ImportDir, "feed"), []byte("extra.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m, err := policy.New(t.Context(), b.dash.db, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	b.dash.proxy.manager.Store(m)
	for _, cmd := range []string{"add extra domains file:feed", "refresh extra"} {
		if _, err := m.Execute(t.Context(), strings.Fields(cmd)); err != nil {
			t.Fatal(err)
		}
	}
	b.expect(t, "/admin", nil, 200)
	b.expect(t, "/admin/login", url.Values{"password": {testPassword}}, 303)
	page := b.expect(t, "/admin/lists", nil, 200)
	if !strings.Contains(page, `value="enable-profiles"`) {
		t.Fatal("missing feed scope selector")
	}
	form := url.Values{"name": {"extra"}, "action": {"enable-profiles"}, "revision": {fmt.Sprint(m.Settings().Revision)}}
	b.expect(t, "/admin/edit", form, 303)
	b.expect(t, "/admin/edit", form, 409)
	if page = b.expect(t, "/admin/lists", nil, 200); !strings.Contains(page, ">Profiles only<") || m.Snapshot().Match("extra.test", true, 0).Action != "" {
		t.Fatal("scope change failed")
	}
	form.Set("action", "enable")
	form.Set("revision", fmt.Sprint(m.Settings().Revision))
	b.expect(t, "/admin/edit", form, 303)
	if m.Snapshot().Match("extra.test", true, 0).Action != "deny" {
		t.Fatal("default list membership was not restored")
	}
}
