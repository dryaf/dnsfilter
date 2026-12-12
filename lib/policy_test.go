package lib

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
)

type policyHarness struct {
	t                        *testing.T
	filter                   *DNSFilter
	manager                  *policy.Manager
	primary, ads, unfiltered atomic.Int32
}

func setupPolicy(t *testing.T) *policyHarness {
	t.Helper()
	dir := t.TempDir()
	cfg := policy.Defaults()
	cfg.Mode = "hybrid"
	cfg.ImportDir = dir
	store, err := storage.Open(t.Context(), filepath.Join(dir, "state", "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	h := &policyHarness{t: t}
	resolver := func(counter *atomic.Int32) *Resolver {
		return &Resolver{dnsClient: &mockDNSClient{Handler: func(q *dns.Msg) (*dns.Msg, error) {
			counter.Add(1)
			msg, err := handlerPass(q)
			if q.Question[0].Name == "alias.test." {
				msg.Answer[0].Header().Name = "target.test."
				msg.Answer = append([]dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: "alias.test.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "target.test."}}, msg.Answer...)
			}
			return msg, err
		}}}
	}
	h.filter = &DNSFilter{Config: &Config{Blocklists: cfg, FilterAds: true, FilterMalware: true, Whitelist: []string{"safe.ad.test."}, Resolvers: map[string]*Resolver{
		"resolver_unfiltered": resolver(&h.unfiltered), "resolver_anti_ads": resolver(&h.ads), "resolver_anti_malware": resolver(&h.primary),
	}}, Cache: NewDNSCache(50, 1), stats: &Stats{}}
	h.filter.Config.Profiles.Enabled = true
	m, err := policy.NewWithProfiles(t.Context(), store, cfg, false, h.filter.Config.ProfileOptions())
	if err != nil {
		t.Fatal(err)
	}
	h.manager = m
	h.filter.manager.Store(m)
	if err := os.WriteFile(filepath.Join(dir, "list"), []byte("ad.test\ntarget.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	h.edit("add ads wildcard file:list")
	h.edit("refresh ads")
	h.edit("enable ads")
	return h
}

func (h *policyHarness) edit(command string) {
	h.t.Helper()
	if _, err := h.manager.Execute(h.t.Context(), strings.Fields(command)); err != nil {
		h.t.Fatal(err)
	}
}

func (h *policyHarness) query(name string) *dns.Msg {
	h.t.Helper()
	w := &mockResponseWriter{remoteAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}}
	h.filter.Resolve(w, new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA))
	if w.lastMsg == nil {
		h.t.Fatal("no DNS reply")
	}
	return w.lastMsg
}

func TestLocalNegativeAnswer(t *testing.T) {
	h := setupPolicy(t)
	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeMX, dns.TypeTXT} {
		req := new(dns.Msg).SetQuestion("x.AD.test.", typ)
		req.AuthenticatedData = true
		req.SetEdns0(1232, true)
		reply, err := h.filter.lookup(t.Context(), req, slog.Default(), true)
		if err != nil || reply.Rcode != dns.RcodeNameError || reply.AuthenticatedData || reply.Ns[0].(*dns.SOA).Minttl != 60 || reply.IsEdns0().Option[0].(*dns.EDNS0_EDE).InfoCode != 17 {
			t.Fatalf("bad local response: %v %v", reply, err)
		}
	}
	signedReq := new(dns.Msg).SetQuestion("ad.test.", dns.TypeA)
	signedReq.SetTsig("key.", dns.HmacSHA256, 300, time.Now().Unix())
	if msg, err := h.filter.lookup(t.Context(), signedReq, slog.Default(), true); err != nil || msg.Rcode != dns.RcodeRefused {
		t.Fatalf("signed reply: %v, %v", msg, err)
	}
	if h.primary.Load()+h.ads.Load()+h.unfiltered.Load() != 0 || len(h.filter.Cache.items) != 0 {
		t.Fatal("direct block reached upstream or cache")
	}
}

func TestPolicyRouting(t *testing.T) {
	h := setupPolicy(t)
	h.edit("deny safe.ad.test exact")
	h.query("safe.ad.test")
	h.query("hybrid.test")
	h.edit("allow ad.test exact")
	h.query("ad.test")
	if h.primary.Load() != 2 || h.ads.Load() != 1 || h.unfiltered.Load() != 1 {
		t.Fatal("hybrid, exception or whitelist path")
	}
	h.filter.Config.Blocklists.Mode = "local"
	h.query("local.test")
	h.filter.Config.Blocklists.Mode = "upstream"
	h.query("x.ad.test")
	h.filter.Config.FilterAds = false
	h.filter.Config.Blocklists.Mode = "hybrid"
	h.query("y.ad.test")
	h.edit("deny another.test suffix")
	if h.query("another.test").Rcode != dns.RcodeNameError || h.primary.Load() != 5 || h.ads.Load() != 2 {
		t.Fatalf("primary=%d ads=%d", h.primary.Load(), h.ads.Load())
	}
}

func TestPolicyCacheAndAliases(t *testing.T) {
	h := setupPolicy(t)
	h.query("clean.test")
	h.query("clean.test")
	h.edit("deny clean.test exact 20s")
	msg := h.query("clean.test")
	if msg.Rcode != dns.RcodeNameError || msg.Ns[0].(*dns.SOA).Minttl > 20 || h.primary.Load() != 1 {
		t.Fatal("stale positive after temporary deny")
	}
	h.edit("revoke clean.test exact")
	h.query("clean.test")
	if h.primary.Load() != 2 {
		t.Fatal("reused old generation")
	}
	if h.query("alias.test").Rcode != dns.RcodeNameError {
		t.Fatal("CNAME bypassed policy")
	}
	h.edit("allow target.test exact 20s")
	for range 2 {
		answer := h.query("alias.test")
		if answer.Rcode != dns.RcodeSuccess || answer.Answer[0].Header().Ttl > 20 || answer.Answer[1].Header().Ttl > 20 {
			t.Fatalf("alias TTL: %v", answer)
		}
	}
	if h.primary.Load() != 4 {
		t.Fatal("expected alias cache hit")
	}
	h.edit("revoke target.test exact")
	// Simulate an existing positive cache record to verify hit-path inspection.
	q := new(dns.Msg).SetQuestion("alias.test.", dns.TypeA)
	key := h.filter.plan("alias.test.", netip.Addr{}).cacheKey(h.filter.Cache.GenerateRequestKey(q))
	alias := new(dns.Msg).SetReply(q)
	alias.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: "alias.test.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 120}, Target: "target.test."}, &dns.A{Hdr: dns.RR_Header{Name: "target.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(1, 2, 3, 4)}}
	h.filter.Cache.Set(key, alias)
	if h.query("alias.test").Rcode != dns.RcodeNameError || h.primary.Load() != 4 {
		t.Fatal("cached alias bypassed local policy")
	}
}

func TestInFlightPolicyChange(t *testing.T) {
	h := setupPolicy(t)
	entered, release := make(chan struct{}), make(chan struct{})
	h.filter.Config.Resolvers["resolver_anti_malware"].dnsClient = &mockDNSClient{Handler: func(req *dns.Msg) (*dns.Msg, error) { close(entered); <-release; return handlerPass(req) }}
	done := make(chan *dns.Msg, 1)
	go func() {
		req := new(dns.Msg).SetQuestion("changing.test.", dns.TypeA)
		msg, _ := h.filter.lookup(context.Background(), req, slog.Default(), true)
		done <- msg
	}()
	<-entered
	h.edit("deny changing.test exact")
	close(release)
	if msg := <-done; msg == nil || msg.Rcode != dns.RcodeSuccess {
		t.Fatal("in-flight request lost snapshot")
	}
	if h.query("changing.test").Rcode != dns.RcodeNameError {
		t.Fatal("old result polluted new policy")
	}
}

func TestTemporaryAllowExpires(t *testing.T) {
	h := setupPolicy(t)
	h.edit("allow x.ad.test exact 2s")
	msg := h.query("x.ad.test")
	if msg.Rcode != dns.RcodeSuccess || msg.Answer[0].Header().Ttl > 2 || h.ads.Load() != 0 {
		t.Fatal("temporary allow not bounded")
	}
	expiry := h.filter.plan("x.ad.test", netip.Addr{}).decision.Expires
	time.Sleep(time.Until(time.Unix(expiry, 0)) + time.Millisecond)
	if h.query("x.ad.test").Rcode != dns.RcodeNameError {
		t.Fatal("expired allow still active")
	}
}
