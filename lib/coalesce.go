package lib

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Only simultaneous cache-eligible requests share an upstream exchange.
// The first caller owns the work. Waiters keep their own contexts, question
// IDs, downstream transport limits, client accounting and policy snapshots.
type pendingLookup struct {
	done    chan struct{} // allocated under the cache lock on the first join
	answer  resolution
	err     error
	at      time.Time
	private bool
}

func (p *DNSFilter) resolveCached(ctx context.Context, req *dns.Msg, logger *slog.Logger, pl lookupPlan, key string) (resolution, error) {
	for {
		if err := ctx.Err(); err != nil {
			return resolution{}, err
		}
		hit, pending, owner := p.Cache.lookup(key, true)
		if hit.cached {
			atomic.AddUint64(&p.stats.CacheHits, 1)
			hit.msg.Id = req.Id
			result, _ := p.finish(req, hit, pl)
			return result, nil
		}
		if owner || pending == nil {
			return p.fill(ctx, req, logger, pl, key, pending)
		}
		select {
		case <-ctx.Done():
			return resolution{}, ctx.Err()
		case <-pending.done:
		}
		if err := ctx.Err(); err != nil {
			return resolution{}, err
		}
		if pending.err != nil {
			return resolution{}, pending.err
		}
		if pending.private {
			// A signed or exchange-specific reply cannot be replayed. Send
			// independent requests instead of serializing all waiters.
			return p.uncached(ctx, req, logger, pl)
		}
		answer := pending.answer
		if answer.msg == nil {
			// The owner was canceled. Elect a new one from the remaining callers.
			continue
		}
		answer.msg = answer.msg.Copy()
		answer.msg.Id = req.Id
		answer.coalesced = true
		ageResponseTTL(answer.msg, uint64(max(0, time.Since(pending.at)/time.Second)))
		result, _ := p.finish(req, answer, pl)
		return result, nil
	}
}

func (p *DNSFilter) fill(ctx context.Context, req *dns.Msg, logger *slog.Logger, pl lookupPlan, key string, pending *pendingLookup) (resolution, error) {
	var answer resolution
	var err error
	var entry CacheEntry
	// Release the key even when the network handler recovers a panic.
	defer func() {
		p.Cache.publish(key, entry, pending)
		if pending != nil && pending.done != nil {
			pending.complete(answer, err, ctx.Err())
		}
	}()
	answer, err = p.upstream(ctx, req, logger, pl)
	if err != nil {
		return resolution{}, err
	}
	result, cacheable := p.finish(req, answer, pl)
	if cacheable {
		entry = p.Cache.prepare(result.msg, result.decision)
	}
	return result, nil
}

func (pending *pendingLookup) complete(answer resolution, err, ownerErr error) {
	defer close(pending.done)
	if err != nil {
		if ownerErr == nil {
			pending.err = err
		}
		return
	}
	if answer.msg == nil {
		return
	}
	if !shareableReply(answer.msg) {
		pending.private = true
		return
	}
	// The owner's writer can mutate its reply as soon as we return.
	answer.msg = answer.msg.Copy()
	pending.answer, pending.at = answer, time.Now()
}

// Cache entries lose their OPT record, but a pending reply still contains
// upstream metadata. Only forward ordinary EDNS and filtering evidence.
func shareableReply(msg *dns.Msg) bool {
	if msg.Truncated || signed(msg) {
		return false
	}
	for _, rr := range msg.Extra {
		if opt, ok := rr.(*dns.OPT); ok {
			for _, option := range opt.Option {
				switch option.(type) {
				case *dns.EDNS0_EDE, *dns.EDNS0_PADDING:
				default:
					return false
				}
			}
		}
	}
	return true
}
