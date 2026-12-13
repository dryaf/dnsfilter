package lib

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/dryaf/dnsfilter/internal/policy"
)

// One snapshot determines the cache namespace, upstream path and alias checks
// for this request, even if a refresh publishes while a resolver is running.
type lookupPlan struct {
	snapshot               *policy.Snapshot
	profile                policy.Selection
	primary, mode          string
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

// ProfilesConfig is an operator-controlled switch. Profiles and their
// assignments belong to SQLite, independently of YAML redeployments.
type ProfilesConfig struct {
	Enabled bool `yaml:"enabled"`
}

var resolverForRole = map[string]string{
	"family": "resolver_anti_porn", "malware": "resolver_anti_malware",
	"unfiltered": "resolver_unfiltered", "ads": "resolver_anti_ads",
}

// ProfileOptions captures available roles for both offline and live validation.
func (c *Config) ProfileOptions() policy.ProfileOptions {
	opts := policy.ProfileOptions{
		Enabled: c.Profiles.Enabled, Resolvers: map[string]policy.ResolverEndpoint{},
		Primary: c.defaultPrimary(), Ads: c.defaultAds(),
		Whitelist: slices.Clone(c.Whitelist), AllowedClients: slices.Clone(c.AllowedClients),
	}
	for role, name := range resolverForRole {
		if r := c.Resolvers[name]; r != nil {
			opts.Resolvers[role] = policy.ResolverEndpoint{
				Protocol: r.Protocol, Addr: r.Addr, URL: r.URL, TLSServerName: r.TLSServerName,
			}
		}
	}
	return opts
}

func (c *Config) defaultPrimary() string {
	switch {
	case c.FilterPorn:
		return "family"
	case c.FilterMalware:
		return "malware"
	default:
		return "unfiltered"
	}
}

func (c *Config) defaultAds() string {
	if !c.FilterAds {
		return "off"
	}
	if c.Blocklists.Mode == "" {
		return "upstream"
	}
	return c.Blocklists.Mode
}

func (p *DNSFilter) plan(name string, ip netip.Addr) lookupPlan {
	return p.Config.planAt(p.manager.Load().Snapshot(), name, ip, p.now().Unix())
}

func (c *Config) planAt(snapshot *policy.Snapshot, name string, ip netip.Addr, now int64) lookupPlan {
	sel := snapshot.Select(ip)
	pl := lookupPlan{snapshot: snapshot, profile: sel, primary: sel.Primary, mode: sel.Ads, whitelist: name != "" && c.whitelisted(name)}
	if pl.whitelist {
		pl.primary, pl.mode = "unfiltered", "off"
		return pl
	}
	if pl.primary == "" || pl.primary == "inherit" {
		pl.primary = c.defaultPrimary()
	}
	if pl.mode == "" || pl.mode == "inherit" {
		pl.mode = c.defaultAds()
	}
	pl.public = pl.mode == "local" || pl.mode == "hybrid"
	if name != "" {
		pl.decision = snapshot.MatchProfile(name, pl.public, now, sel)
	}
	pl.ads = (pl.mode == "upstream" || pl.mode == "hybrid") && pl.decision.Action != "allow"
	return pl
}

func (pl lookupPlan) cacheKey(base string) string {
	if base == "" || pl.snapshot == nil {
		return base
	}
	return fmt.Sprintf("%s|%d|%s|%d|%t|%s|%s|%s|%d", base, pl.snapshot.Generation, pl.profile.ID, pl.profile.Revision, pl.whitelist, pl.primary, pl.mode, pl.decision.Action, pl.decision.Expires)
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

func (p *DNSFilter) ttlUntil(expiry int64) uint32 {
	remaining := max(0, time.Unix(expiry, 0).Sub(p.now())/time.Second)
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
		ttl = min(ttl, p.ttlUntil(expiry))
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
	deny, expiry := p.aliasPolicy(result.msg, pl)
	if deny.Action == "deny" {
		if signed(result.msg) {
			return refused(req), false
		}
		block := p.local(req, deny, expiry)
		block.cached, block.coalesced = result.cached, result.coalesced
		block.decision.alias = true
		for _, source := range result.decision.matches {
			block.decision.match(source)
		}
		return block, false
	}
	if expiry != 0 {
		if signed(result.msg) || signed(req) {
			return refused(req), false
		}
		limitResponseTTL(result.msg, p.ttlUntil(expiry))
	}
	return result, true
}

func (p *DNSFilter) lookup(ctx context.Context, r *dns.Msg, logger *slog.Logger, useCache bool) (*dns.Msg, error) {
	result, err := p.resolve(ctx, r, logger, useCache, netip.Addr{})
	return result.msg, err
}

func (p *DNSFilter) resolve(ctx context.Context, r *dns.Msg, logger *slog.Logger, useCache bool, ip netip.Addr) (resolution, error) {
	pl := p.plan(r.Question[0].Name, ip)
	if pl.decision.Action == "deny" {
		return p.local(r, pl.decision, pl.decision.Expires), nil
	}
	if pl.public && pl.snapshot == nil {
		return resolution{}, errors.New("local policy unavailable")
	}
	var cacheKey string
	if useCache && p.Cache != nil && !isReadinessProbe(r, ip) {
		cacheKey = pl.cacheKey(p.Cache.GenerateRequestKey(r))
	}
	if cacheKey != "" {
		return p.resolveCached(ctx, r, logger, pl, cacheKey)
	}
	return p.uncached(ctx, r, logger, pl)
}

func (p *DNSFilter) uncached(ctx context.Context, r *dns.Msg, logger *slog.Logger, pl lookupPlan) (resolution, error) {
	answer, err := p.upstream(ctx, r, logger, pl)
	if err != nil {
		return resolution{}, err
	}
	result, _ := p.finish(r, answer, pl)
	return result, nil
}

func (p *DNSFilter) aliasPolicy(msg *dns.Msg, pl lookupPlan) (policy.Decision, int64) {
	expiry := pl.decision.Expires
	var deny policy.Decision
	for _, rr := range msg.Answer {
		target := aliasTarget(rr)
		if target == "" || target == "." || p.Config.whitelisted(target) {
			continue
		}
		d := pl.snapshot.MatchProfile(target, pl.public, p.now().Unix(), pl.profile)
		expiry = sooner(expiry, d.Expires)
		if d.Action == "deny" {
			deny.Action = "deny"
			if d.Custom && (!deny.Custom || !d.ProfileRule) {
				deny.Custom = true
				deny.Winner = d.Winner
				deny.ProfileRule = d.ProfileRule
			}
			deny.Sources = append(deny.Sources, d.Sources...)
		}
	}
	return deny, expiry
}

// In HTTPS and SVCB records only priority zero denotes AliasMode. A
// ServiceMode endpoint is one of potentially many alternatives.
func aliasTarget(rr dns.RR) string {
	switch a := rr.(type) {
	case *dns.CNAME:
		return a.Target
	case *dns.HTTPS:
		if a.Priority == 0 {
			return a.Target
		}
	case *dns.SVCB:
		if a.Priority == 0 {
			return a.Target
		}
	}
	return ""
}
