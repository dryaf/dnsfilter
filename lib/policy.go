package lib

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/dryaf/dnsfilter/internal/policy"
)

// One snapshot determines the cache namespace, upstream path and CNAME checks
// for this request, even if a refresh publishes while a resolver is running.
type lookupPlan struct {
	snapshot               *policy.Snapshot
	decision               policy.Decision
	whitelist, public, ads bool
}

func (c *Config) whitelisted(name string) bool {
	name = dns.CanonicalName(name)
	for _, domain := range c.Whitelist {
		if dns.CanonicalName(domain) == name {
			return true
		}
	}
	return false
}

func (p *DNSFilter) plan(name string) lookupPlan {
	snapshot := p.manager.Load().Snapshot()
	cfg := p.Config
	plan := lookupPlan{snapshot: snapshot, whitelist: cfg.whitelisted(name)}
	if plan.whitelist {
		return plan
	}
	plan.public = cfg.FilterAds && (cfg.Blocklists.Mode == "hybrid" || cfg.Blocklists.Mode == "local")
	plan.decision = snapshot.Match(name, plan.public, p.now().Unix())
	plan.ads = cfg.FilterAds && cfg.Blocklists.Mode != "local" && plan.decision.Action != "allow"
	return plan
}

func (pl lookupPlan) cacheKey(base string) string {
	if base == "" || pl.snapshot == nil {
		return base
	}
	return fmt.Sprintf("%s|%d|%t|%t|%t|%s|%d", base, pl.snapshot.Generation, pl.whitelist, pl.public, pl.ads, pl.decision.Action, pl.decision.Expires)
}

func signed(m *dns.Msg) bool {
	if m == nil {
		return false
	}
	if m.IsTsig() != nil {
		return true
	}
	for _, rr := range m.Extra {
		if _, ok := rr.(*dns.SIG); ok {
			return true
		}
	}
	return false
}

func ttlUntil(expiry int64) uint32 {
	remaining := max(0, time.Until(time.Unix(expiry, 0))/time.Second)
	return uint32(min(remaining, 1<<32-1))
}

func (p *DNSFilter) blocked(req *dns.Msg, expiry int64) *dns.Msg {
	if signed(req) {
		return new(dns.Msg).SetRcode(req, dns.RcodeRefused)
	}
	atomic.AddUint64(&p.stats.BlockedTotal, 1)
	ttl := uint32(60)
	if seconds := p.Config.Blocklists.BlockTTL / time.Second; seconds > 0 && seconds <= 3600 {
		ttl = uint32(seconds)
	}
	if expiry != 0 {
		ttl = min(ttl, ttlUntil(expiry))
	}
	reply := new(dns.Msg).SetRcode(req, dns.RcodeNameError)
	reply.AuthenticatedData = false
	reply.RecursionAvailable = true
	reply.Ns = []dns.RR{&dns.SOA{
		Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
		Ns:  "blocked.invalid.", Mbox: "hostmaster.invalid.", Serial: 1, Refresh: 60, Retry: 60, Expire: 3600, Minttl: ttl,
	}}
	if opt := req.IsEdns0(); opt != nil {
		reply.SetEdns0(maxUDPPayloadSize, opt.Do())
		reply.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeFiltered}}
	}
	return reply
}

func sooner(expiry, next int64) int64 {
	if next > 0 && (expiry == 0 || next < expiry) {
		return next
	}
	return expiry
}

func (p *DNSFilter) local(req *dns.Msg, d policy.Decision, expiry int64) resolution {
	msg := p.blocked(req, expiry)
	if msg.Rcode == dns.RcodeRefused {
		return refused(req)
	}
	return resolution{msg: msg, decision: localDecision(d)}
}

func refused(req *dns.Msg) resolution {
	return resolution{msg: new(dns.Msg).SetRcode(req, dns.RcodeRefused), decision: decision{outcome: failure, source: "authentication"}}
}

// finish checks aliases on hits and fresh answers alike. Replacements never
// become shared DNS cache entries or fresh upstream observations.
func (p *DNSFilter) finish(req *dns.Msg, result resolution, pl lookupPlan) (resolution, bool) {
	if pl.whitelist || pl.snapshot == nil {
		return result, true
	}
	expiry := pl.decision.Expires
	var deny policy.Decision
	for _, rr := range result.msg.Answer {
		alias, ok := rr.(*dns.CNAME)
		if !ok || p.Config.whitelisted(alias.Target) {
			continue
		}
		d := pl.snapshot.Match(alias.Target, pl.public, p.now().Unix())
		expiry = sooner(expiry, d.Expires)
		if d.Action == "deny" {
			deny.Action = "deny"
			deny.Custom = deny.Custom || d.Custom
			deny.Sources = append(deny.Sources, d.Sources...)
		}
	}
	if deny.Action == "deny" {
		if signed(result.msg) {
			return refused(req), false
		}
		block := p.local(req, deny, expiry)
		block.cached = result.cached
		for _, source := range result.decision.matches {
			block.decision.match(source)
		}
		return block, false
	}
	if expiry != 0 {
		if signed(result.msg) || signed(req) {
			return refused(req), false
		}
		limitResponseTTL(result.msg, ttlUntil(expiry))
	}
	return result, true
}

func (p *DNSFilter) lookup(ctx context.Context, r *dns.Msg, logger *slog.Logger, useCache bool) (*dns.Msg, error) {
	result, err := p.resolve(ctx, r, logger, useCache)
	return result.msg, err
}

func (p *DNSFilter) resolve(ctx context.Context, r *dns.Msg, logger *slog.Logger, useCache bool) (resolution, error) {
	pl := p.plan(r.Question[0].Name)
	if pl.decision.Action == "deny" {
		return p.local(r, pl.decision, pl.decision.Expires), nil
	}
	if pl.public && pl.snapshot == nil {
		return resolution{}, errors.New("local policy unavailable")
	}
	var cacheKey string
	if useCache && p.Cache != nil {
		cacheKey = pl.cacheKey(p.Cache.GenerateRequestKey(r))
		if cached, d := p.Cache.get(cacheKey); cached != nil {
			atomic.AddUint64(&p.stats.CacheHits, 1)
			cached.Id = r.Id
			result, _ := p.finish(r, resolution{msg: cached, decision: d, cached: true}, pl)
			return result, nil
		}
	}
	answer, err := p.upstream(ctx, r, logger, pl)
	if err != nil {
		return resolution{}, err
	}
	result, cacheable := p.finish(r, answer, pl)
	if cacheKey != "" && cacheable {
		p.Cache.set(cacheKey, result.msg, result.decision)
	}
	return result, nil
}
