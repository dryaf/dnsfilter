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
	plan.decision = snapshot.Match(name, plan.public, time.Now().Unix())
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

// finish applies local policy to both cached and fresh upstream answers.
// Local replacements never become shared DNS cache entries.
func (p *DNSFilter) finish(req, answer *dns.Msg, pl lookupPlan) (*dns.Msg, bool) {
	if pl.whitelist || pl.snapshot == nil {
		return answer, true
	}
	expiry := pl.decision.Expires
	for _, rr := range answer.Answer {
		alias, ok := rr.(*dns.CNAME)
		if !ok || p.Config.whitelisted(alias.Target) {
			continue
		}
		d := pl.snapshot.Match(alias.Target, pl.public, time.Now().Unix())
		expiry = sooner(expiry, d.Expires)
		if d.Action == "deny" {
			if signed(answer) {
				return new(dns.Msg).SetRcode(req, dns.RcodeRefused), false
			}
			return p.blocked(req, expiry), false
		}
	}
	if expiry != 0 {
		if signed(answer) || signed(req) {
			return new(dns.Msg).SetRcode(req, dns.RcodeRefused), false
		}
		limitResponseTTL(answer, ttlUntil(expiry))
	}
	return answer, true
}

func (p *DNSFilter) lookup(ctx context.Context, r *dns.Msg, logger *slog.Logger, useCache bool) (*dns.Msg, error) {
	pl := p.plan(r.Question[0].Name)
	if pl.decision.Action == "deny" {
		return p.blocked(r, pl.decision.Expires), nil
	}
	if pl.public && pl.snapshot == nil {
		return nil, errors.New("local policy unavailable")
	}
	var cacheKey string
	if useCache && p.Cache != nil {
		cacheKey = pl.cacheKey(p.Cache.GenerateRequestKey(r))
		if cached := p.Cache.Get(cacheKey); cached != nil {
			atomic.AddUint64(&p.stats.CacheHits, 1)
			cached.Id = r.Id
			result, _ := p.finish(r, cached, pl)
			return result, nil
		}
	}
	answer, err := p.upstream(ctx, r, logger, pl)
	if err != nil {
		return nil, err
	}
	result, cacheable := p.finish(r, answer, pl)
	if cacheKey != "" && cacheable {
		p.Cache.Set(cacheKey, result)
	}
	return result, nil
}
