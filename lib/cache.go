package lib

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// CacheEntry stores an immutable answer and its validity window.
type CacheEntry struct {
	decision decision
	Msg      *dns.Msg
	StoredAt time.Time
	Expires  time.Time
}

// Full caches recycle the oldest slot and list node. Readers copy the entry
// under the lock and never retain the mutable slot itself.
type cacheSlot struct {
	CacheEntry
	key   string
	order *list.Element
}

// DNSCache holds TTL-limited answers in most-recently-used order.
type DNSCache struct {
	recency  list.List
	pending  map[string]*pendingLookup
	now      func() time.Time
	items    map[string]*cacheSlot
	mu       sync.RWMutex
	capacity int
	minTTL   uint32
}

// NewDNSCache limits entries by count and skips TTLs below minTTL seconds.
func NewDNSCache(capacity int, minTTL uint32) *DNSCache {
	if capacity <= 0 {
		capacity = 1000
	}
	return &DNSCache{
		now:      time.Now,
		items:    make(map[string]*cacheSlot),
		pending:  make(map[string]*pendingLookup),
		capacity: capacity,
		minTTL:   minTTL,
	}
}

// GenerateKey creates a unique key based on the Question (Name, Type, Class).
func (c *DNSCache) GenerateKey(q dns.Question) string {
	var buf [sha256.Size * 2]byte
	return string(appendQuestionKey(buf[:0], q))
}

// Keep the existing key encoding without intermediate formatted strings.
func appendQuestionKey(dst []byte, q dns.Question) []byte {
	var buf [272]byte
	raw := append(buf[:0], q.Name...)
	raw = strconv.AppendUint(append(raw, '|'), uint64(q.Qtype), 10)
	raw = strconv.AppendUint(append(raw, '|'), uint64(q.Qclass), 10)
	hash := sha256.Sum256(raw)
	return hex.AppendEncode(dst, hash[:])
}

func bypassCache(m *dns.Msg) bool {
	return m.Response || m.Truncated || m.Authoritative || m.RecursionAvailable || m.Zero || m.Rcode != 0 ||
		m.Opcode != dns.OpcodeQuery || len(m.Question) != 1 || len(m.Answer) != 0 || len(m.Ns) != 0
}

// GenerateRequestKey keeps responses with different DNSSEC and recursion
// semantics separate. Transaction-specific EDNS options and signed messages
// bypass the shared cache.
func (c *DNSCache) GenerateRequestKey(m *dns.Msg) string {
	if bypassCache(m) {
		return ""
	}
	var edns, do bool
	for _, rr := range m.Extra {
		opt, ok := rr.(*dns.OPT)
		// DO is the only OPT flag represented in the shared key.
		if !ok || edns || opt.Version() != 0 || opt.ExtendedRcode() != 0 || opt.Co() || opt.Z() != 0 || len(opt.Option) != 0 {
			return ""
		}
		edns, do = true, opt.Do()
	}
	var buf [sha256.Size*2 + 5*6]byte
	key := appendQuestionKey(buf[:0], m.Question[0])
	for _, flag := range [...]bool{m.RecursionDesired, m.CheckingDisabled, m.AuthenticatedData, edns, do} {
		key = strconv.AppendBool(append(key, '|'), flag)
	}
	return string(key)
}

// Get returns an independently mutable message with aged record TTLs.
func (c *DNSCache) Get(key string) *dns.Msg {
	hit, _, _ := c.lookup(key, false)
	return hit.msg
}

// Reserve a cold key under the same lock as the cache check. A racing
// caller either joins the pending lookup or sees the published answer.
func (c *DNSCache) lookup(key string, reserve bool) (resolution, *pendingLookup, bool) {
	c.mu.Lock()
	if slot := c.items[key]; slot != nil {
		now := c.now()
		if now.Before(slot.Expires) {
			c.recency.MoveToFront(slot.order)
			entry := slot.CacheEntry
			c.mu.Unlock()
			// Cache messages are immutable. Copy and age outside the lock.
			msg := entry.Msg.Copy()
			ageResponseTTL(msg, uint64(max(0, now.Sub(entry.StoredAt)/time.Second)))
			return resolution{msg: msg, decision: entry.decision, cached: true}, nil, false
		}
		c.remove(slot)
	}
	defer c.mu.Unlock()
	if !reserve {
		return resolution{}, nil, false
	}
	if pending := c.pending[key]; pending != nil {
		if pending.done == nil {
			pending.done = make(chan struct{})
		}
		return resolution{}, pending, false
	}
	if len(c.pending) >= c.capacity {
		return resolution{}, nil, false
	}
	pending := new(pendingLookup)
	c.pending[key] = pending
	return resolution{}, pending, true
}

func (c *DNSCache) remove(slot *cacheSlot) {
	delete(c.items, slot.key)
	c.recency.Remove(slot.order)
}

// Set stores positive or SOA-backed negative responses within their valid lifetime.
func (c *DNSCache) Set(key string, msg *dns.Msg) {
	if key != "" {
		entry := c.prepare(msg, decision{outcome: ordinary, source: "cache"})
		c.publish(key, entry, nil)
	}
}

func (c *DNSCache) prepare(msg *dns.Msg, d decision) CacheEntry {
	minTTL, cacheable := responseTTL(msg)
	minTTL = min(minTTL, 3600)
	if !cacheable || minTTL == 0 || minTTL < c.minTTL || signed(msg) {
		return CacheEntry{}
	}
	// Own the cached message: packing or truncating the caller's response may
	// mutate it concurrently with another request's cache lookup.
	cached := msg.Copy()
	normalizeNegativeTTL(cached)
	extra := cached.Extra[:0]
	for _, rr := range cached.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			extra = append(extra, rr)
		}
	}
	clear(cached.Extra[len(extra):])
	cached.Extra = extra

	now := c.now()
	return CacheEntry{decision: d, Msg: cached, StoredAt: now, Expires: now.Add(time.Duration(minTTL) * time.Second)}
}

// Publish the answer and release the pending key in one critical section.
func (c *DNSCache) publish(key string, entry CacheEntry, pending *pendingLookup) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if pending != nil {
		delete(c.pending, key)
	}
	if entry.Msg == nil {
		return
	}
	slot := c.items[key]
	if slot == nil {
		if len(c.items) >= c.capacity {
			slot = c.recency.Back().Value.(*cacheSlot)
			delete(c.items, slot.key)
		} else {
			slot = new(cacheSlot)
			slot.order = c.recency.PushFront(slot)
		}
		slot.key = key
		c.items[key] = slot
	}
	slot.CacheEntry = entry
	c.recency.MoveToFront(slot.order)
}

func (c *DNSCache) cleanupLoop(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			c.prune()
		}
	}
}

func (c *DNSCache) prune() {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	for _, slot := range c.items {
		if !now.Before(slot.Expires) {
			c.remove(slot)
		}
	}
}
