package lib

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestDNSWeeklyTransitions(t *testing.T) {
	h := routedPolicy(t)
	h.edit("deny fun.test suffix mon@21:00-21:01")
	h.edit("allow ad.test exact mon@21:00-21:01")
	boundary := time.Date(2030, 1, 7, 21, 0, 0, 0, time.UTC)
	now := boundary.Add(-10 * time.Second)
	h.filter.Cache.now = func() time.Time { return now }
	for range 2 {
		if r := h.answer(familyPeer, "fun.test", false, dns.RcodeSuccess); r.Answer[0].Header().Ttl != 10 {
			t.Fatal("cached positive crosses start", r)
		}
		if r := h.answer(familyPeer, "ad.test", true, dns.RcodeNameError); r.Ns[0].(*dns.SOA).Minttl != 10 {
			t.Fatal("list block crosses exception", r)
		}
	}
	if h.primary.Load() != 1 {
		t.Error("expected a cache hit")
	}
	now = boundary.Add(52 * time.Second)
	if r := h.answer(familyPeer, "fun.test", true, dns.RcodeNameError); r.Ns[0].Header().Ttl != 8 {
		t.Fatal("block crosses end", r)
	}
	if r := h.answer(familyPeer, "ad.test", false, dns.RcodeSuccess); r.Answer[0].Header().Ttl != 8 {
		t.Fatal("allow crosses end", r)
	}
	d := &dashboard{proxy: h.filter, peers: h.filter.peers.Load()}
	if !strings.Contains(personalRequest(d, familyPeer, "GET", "/").Body.String(), "recurring schedule") {
		t.Error("missing schedule explanation")
	}
	now = boundary.Add(time.Minute)
	h.answer(familyPeer, "fun.test", false, dns.RcodeSuccess)
	h.answer(familyPeer, "ad.test", true, dns.RcodeNameError)
	if h.primary.Load() != 3 {
		t.Error("wrong upstream count", h.primary.Load())
	}
}

func TestServiceBindingAliasPolicy(t *testing.T) {
	h := routedPolicy(t)
	p := h.filter
	p.Config.Resolvers["resolver_anti_malware"].dnsClient = &mockDNSClient{Handler: func(q *dns.Msg) (*dns.Msg, error) {
		h.primary.Add(1)
		reply := new(dns.Msg).SetReply(q)
		reply.Answer = []dns.RR{&dns.HTTPS{SVCB: dns.SVCB{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeHTTPS, Class: dns.ClassINET, Ttl: 60}, Target: "target.test."}}}
		return reply, nil
	}}
	h.edit("allow target.test exact daily@20:00-21:00")
	boundary := time.Date(2030, 1, 7, 21, 0, 0, 0, time.UTC)
	now := boundary.Add(-15 * time.Second)
	p.Cache.now = func() time.Time { return now }
	query := func() *dns.Msg {
		w := &mockResponseWriter{remoteAddr: &net.UDPAddr{IP: net.ParseIP(familyPeer)}}
		p.Resolve(w, new(dns.Msg).SetQuestion("service.test.", dns.TypeHTTPS))
		return w.lastMsg
	}
	for range 2 {
		r := query()
		if r == nil || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
			t.Fatal("expected alias", r)
		}
		if r.Answer[0].Header().Ttl != 15 {
			t.Fatal("alias allow TTL", r)
		}
	}
	if h.primary.Load() != 1 {
		t.Fatal("expected alias cache hit")
	}
	now = boundary
	if r := query(); r == nil || r.Rcode != dns.RcodeNameError {
		t.Fatal("alias bypassed schedule", r)
	}
	e := p.peers.Load().snapshot(netip.MustParseAddr(familyPeer)).Events[0]
	if !e.Alias || e.Domain != "service.test" || e.Cause != listBlock {
		t.Fatal(e)
	}
}

func TestCachedSVCBTarget(t *testing.T) {
	h := setupPolicy(t)
	p := h.filter
	for _, tc := range []struct {
		target   string
		priority uint16
		code     int
	}{
		{"target.test.", 0, dns.RcodeNameError}, {"target.test.", 1, dns.RcodeSuccess}, {"safe.ad.test.", 0, dns.RcodeSuccess}, {".", 0, dns.RcodeSuccess},
	} {
		q := new(dns.Msg).SetQuestion("service.test.", dns.TypeSVCB)
		reply := new(dns.Msg).SetReply(q)
		reply.Answer = []dns.RR{&dns.SVCB{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 60}, Target: tc.target, Priority: tc.priority}}
		key := p.plan("service.test.", netip.Addr{}).cacheKey(p.Cache.GenerateRequestKey(q))
		p.Cache.Set(key, reply)
		w := &mockResponseWriter{remoteAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}}
		p.Resolve(w, q)
		if w.lastMsg == nil || w.lastMsg.Rcode != tc.code || h.primary.Load() != 0 {
			t.Fatal(tc, w.lastMsg)
		}
	}
}

func TestScheduledRuleEditor(t *testing.T) {
	b := signedInBrowser(t)
	m := b.dash.proxy.manager.Load()
	rev := func() string { return fmt.Sprint(m.Settings().Revision) }
	form := url.Values{"action": {"save-rule"}, "decision": {"deny"}, "domain": {"fun.test"}, "scope": {"exact"}, "permanent": {"yes"}, "day": {"Mon", "Wed"}, "from": {"20:00"}, "revision": {rev()}}
	if page := b.expect(t, "/admin/edit", form, 422); !strings.Contains(page, "both UTC times") || len(m.Rules()) != 0 {
		t.Fatal("accepted partial schedule")
	}
	form.Set("to", "22:00")
	b.expect(t, "/admin/edit", form, 303)
	if !strings.Contains(b.expect(t, "/admin/rules", nil, 200), "mon,wed@20:00-22:00 UTC") {
		t.Fatal("missing saved window")
	}
	check := url.Values{"domain": {"fun.test"}, "at": {"2030-01-07T21:00"}}
	if !strings.Contains(b.expect(t, "/admin/rules", check, 200), "deny by custom rule") {
		t.Error("missed active rule")
	}
	check.Set("at", "2030-01-07T22:00")
	if !strings.Contains(b.expect(t, "/admin/rules", check, 200), "No local match") {
		t.Error("wrong end")
	}
	check.Set("at", "tomorrow")
	b.expect(t, "/admin/rules", check, 422)
	form.Set("revision", rev())
	form.Set("action", "revoke")
	b.expect(t, "/admin/edit", form, 303)
	b.expect(t, "/admin/edit", url.Values{"revision": {rev()}, "action": {"undo-change"}}, 303)
	if r := m.Rules(); len(r) != 1 || r[0].Schedule != "mon,wed@20:00-22:00" {
		t.Fatal("undo lost schedule", r)
	}
}

func TestScheduledProfileEditor(t *testing.T) {
	b := guideSession(t)
	doc := "profiles: [{id: work}]\nassignments: [{profile: work, cidr: 10.99.0.0/24}]"
	page := guidePost(t, b, doc, "save-rule", 200, "target", "work", "decision", "deny", "domain", "games.test", "scope", "suffix", "permanent", "yes", "day", "Mon", "from", "22:00", "to", "06:00")
	doc = readDraft(t, page)
	if !strings.Contains(doc, "mon@22:00-06:00") {
		t.Fatal(doc)
	}
	page = guidePost(t, b, doc, "test", 200, "domain", "play.games.test", "address", workPeer, "at", "2030-01-08T05:30")
	if strings.Count(page, "Blocked locally") != 1 {
		t.Fatal("expected a block only in draft")
	}
	v, err := b.dash.proxy.manager.Load().PreviewProfiles(doc)
	if err != nil {
		t.Fatal(err)
	}
	guidePost(t, b, doc, "apply", 303, "checksum", v.Checksum)
	f := url.Values{"address": {workPeer}, "domain": {"games.test"}, "at": {"2030-01-08T05:59"}}
	if !strings.Contains(b.expect(t, "/admin/diagnose", f, 200), "Blocked locally") {
		t.Fatal("missing overnight block")
	}
	f.Set("at", "2030-01-08T06:00")
	if strings.Contains(b.expect(t, "/admin/diagnose", f, 200), "Blocked locally") {
		t.Fatal("block after end")
	}
}
