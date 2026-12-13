package lib

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

func (p *DNSFilter) upstream(ctx context.Context, request *dns.Msg, logger *slog.Logger, pl lookupPlan) (resolution, error) {
	m := request.Copy()
	if pl.whitelist {
		resolver := p.Config.Resolvers["resolver_unfiltered"]
		if resolver == nil {
			return resolution{}, errors.New("resolver_unfiltered not found for whitelisted domain")
		}
		logger.Debug("whitelist match")
		result := upstreamTarget{resolver, "whitelist"}.exchange(ctx, m, logger)
		if result.err != nil {
			return resolution{}, fmt.Errorf("failed to resolve whitelisted domain: %w", result.err)
		}
		return resolution{msg: result.msg, decision: result.decision}, nil
	}
	// Ask filtering upstreams for EDE even for legacy clients. The downstream
	// writer removes OPT when the client did not request EDNS. Signed queries
	// cannot be altered without invalidating their authentication.
	if (pl.ads || pl.primary != "unfiltered") && m.IsEdns0() == nil && !signed(m) {
		m.SetEdns0(maxUDPPayloadSize, false)
	}

	primary := p.Config.Resolvers[resolverForRole[pl.primary]]
	if primary == nil {
		return resolution{}, errors.New("configured primary resolver not found")
	}
	return p.resolveConcurrently(ctx, m, primary, logger, pl)
}

type upstreamTarget struct {
	resolver *Resolver
	role     string
}

type resolveResult struct {
	decision    decision
	msg         *dns.Msg
	gotFiltered bool
	err         error
	receivedAt  time.Time
}

func ageResolveResults(results []resolveResult) {
	for i := range results {
		if results[i].msg != nil && results[i].msg.IsTsig() == nil {
			// Include time spent waiting for the other resolver in this TTL.
			if age := time.Since(results[i].receivedAt) / time.Second; age > 0 {
				ageResponseTTL(results[i].msg, uint64(age))
			}
		}
	}
}

// Classify each exchange once, before combining the upstream decisions.
// Even a response that loses selection contributes to its resolver's health.
func (target upstreamTarget) exchange(ctx context.Context, m *dns.Msg, logger *slog.Logger) (result resolveResult) {
	start := time.Now()
	defer func() {
		if recover() != nil {
			logger.Error("resolver panic recovered")
			result = resolveResult{err: errors.New("resolver panic"), decision: decision{outcome: failure, source: target.role}}
		}
		// Canceling an unnecessary exchange is not an upstream outage.
		if ctx.Err() != context.Canceled {
			target.resolver.health.record(result.decision.outcome == failure, time.Since(start))
		}
	}()
	result.msg, result.gotFiltered, result.err = target.resolver.resolve(ctx, m, logger)
	result.receivedAt = time.Now()
	result.decision = classify(result.msg, target.role)
	return result
}

func (p *DNSFilter) resolveConcurrently(ctx context.Context, m *dns.Msg, primary *Resolver, logger *slog.Logger, pl lookupPlan) (resolution, error) {
	first := upstreamTarget{primary, p.primaryRole(pl.primary)}
	if !pl.ads {
		result := first.exchange(ctx, m, logger)
		return p.combineResults([]resolveResult{result}, []upstreamTarget{first})
	}
	ads := p.Config.Resolvers["resolver_anti_ads"]
	if ads == nil {
		return resolution{}, errors.New("resolver_anti_ads not found")
	}
	second := upstreamTarget{ads, "ads"}
	// Run the primary on this goroutine. Each transport owns its message.
	// Buffer the result so the secondary can finish after an early return.
	adsQuery := m.Copy()
	adsCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan resolveResult, 1)
	go func() { done <- second.exchange(adsCtx, adsQuery, logger) }()
	main := first.exchange(ctx, m, logger)
	var other resolveResult
	if main.decision.outcome == confirmed {
		// The primary has selection priority. Keep additional evidence only
		// if it has arrived. An inferred block or plain NXDOMAIN still waits.
		select {
		case other = <-done:
		default:
			return p.combineResults([]resolveResult{main}, []upstreamTarget{first})
		}
	} else {
		other = <-done
	}
	results := []resolveResult{main, other}
	ageResolveResults(results)
	return p.combineResults(results, []upstreamTarget{first, second})
}

func (p *DNSFilter) combineResults(results []resolveResult, targets []upstreamTarget) (resolution, error) {
	// Preserve selection precedence, including ordinary NXDOMAIN.
	for i, result := range results {
		if result.gotFiltered {
			atomic.AddUint64(&p.stats.BlockedTotal, 1)
			return selected(results, i), nil
		}
	}
	for i, result := range results {
		if result.err != nil {
			return resolution{}, fmt.Errorf("resolver %s failed: %w", targets[i].resolver.Name, result.err)
		}
	}
	primaryMsg := results[0].msg
	// Preserve negative/error RCODEs from the primary. An ads resolver's error
	// response, however, must never authorize a successful primary response.
	if primaryMsg.Rcode == dns.RcodeSuccess && len(results) > 1 {
		adsMsg := results[1].msg
		if adsMsg.Rcode != dns.RcodeSuccess || adsMsg.Truncated {
			return resolution{}, fmt.Errorf("ads filter did not complete: rcode=%s truncated=%t", dns.RcodeToString[adsMsg.Rcode], adsMsg.Truncated)
		}
		if primaryMsg.IsTsig() != nil {
			return resolution{}, errors.New("cannot combine a signed response with an ads filter verdict")
		}
		primaryTTL, _ := responseTTL(primaryMsg)
		adsTTL, _ := responseTTL(adsMsg)
		// A verdict without a cacheable lifetime authorizes only this lookup.
		limitResponseTTL(primaryMsg, min(primaryTTL, adsTTL))
	}
	return selected(results, 0), nil
}
