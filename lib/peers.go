package lib

import (
	"container/list"
	"crypto/rand"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dryaf/dnsfilter/internal/storage"
)

type blockedEvent struct {
	At             time.Time
	Domain, Reason string
	Inferred       bool
	EDE            uint16
	Cause          blockCause
	Alias          bool
	Scheduled      bool
	Token          string
	Requested      bool
}

// Keep only lookup-time evidence. A subsequent policy edit must never
// change the explanation, and the alias target is never recorded here.
type blockCause uint8

const (
	upstreamBlock blockCause = iota
	globalBlock
	profileBlock
	listBlock
	possibleBlock
)

func causeOf(d decision) blockCause {
	switch {
	case d.outcome == inferred:
		return possibleBlock
	case d.source == "profile-rule":
		return profileBlock
	case d.source == "custom":
		return globalBlock
	case strings.HasPrefix(d.source, "list:"):
		return listBlock
	default:
		return upstreamBlock
	}
}

func (e blockedEvent) Explanation() string {
	switch e.Cause {
	case profileBlock:
		return "A rule for your network blocked this domain."
	case globalBlock:
		return "A rule for everyone on this gateway blocked this domain."
	case listBlock:
		return "This domain matched a blocklist used by your network."
	case possibleBlock:
		return "The DNS provider returned an unspecified address without a filtering code. This may indicate a block, but the reason is uncertain."
	default:
		return "The DNS provider explicitly reported filtering this request. It did not supply a verified reason category."
	}
}

type peerSnapshot struct {
	Started                    time.Time
	activity                   activityRing
	Total, Confirmed, Inferred uint64
	Filters                    map[string]uint64
	Events                     []blockedEvent
}

func (s peerSnapshot) Percentage() float64 {
	if s.Total == 0 {
		return 0
	}
	return 100 * float64(s.Confirmed) / float64(s.Total)
}

type peerEntry struct {
	peerSnapshot
	ip   netip.Addr
	last time.Time
}

type peerStore struct {
	cfg      *Config
	now      func() time.Time
	mu       sync.Mutex
	entries  map[netip.Addr]*list.Element
	lru      list.List
	requests map[string]string
}

func newPeerStore(cfg *Config, now func() time.Time) *peerStore {
	return &peerStore{cfg: cfg, now: now, entries: make(map[netip.Addr]*list.Element)}
}

func (s *peerStore) remove(e *list.Element) {
	entry := s.lru.Remove(e).(*peerEntry)
	for _, event := range entry.Events {
		delete(s.requests, event.Token)
	}
	delete(s.entries, entry.ip)
}

func (s *peerStore) lookup(ip netip.Addr, now time.Time) *peerEntry {
	e := s.entries[ip]
	if e == nil {
		return nil
	}
	entry := e.Value.(*peerEntry)
	d := &s.cfg.Dashboard
	if now.Sub(entry.last) >= d.ClientIdleTTL {
		s.remove(e)
		return nil
	}
	for len(entry.Events) > 0 && now.Sub(entry.Events[0].At) >= d.HistoryTTL {
		delete(s.requests, entry.Events[0].Token)
		entry.Events[0] = blockedEvent{}
		entry.Events = entry.Events[1:]
	}
	return entry
}

func clientAddress(addr net.Addr) netip.Addr {
	var ip netip.Addr
	switch a := addr.(type) {
	case *net.UDPAddr:
		ip = a.AddrPort().Addr().Unmap()
	case *net.TCPAddr:
		ip = a.AddrPort().Addr().Unmap()
	}
	return ip
}

func (s *peerStore) record(ip netip.Addr, name string, d decision) {
	if !s.cfg.dashboardAllowed(ip) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	entry := s.lookup(ip, now)
	if entry == nil {
		if s.lru.Len() >= s.cfg.Dashboard.MaxClients {
			s.remove(s.lru.Back())
		}
		entry = &peerEntry{ip: ip, peerSnapshot: peerSnapshot{Started: now, Filters: make(map[string]uint64)}}
		s.entries[ip] = s.lru.PushFront(entry)
	} else {
		s.lru.MoveToFront(s.entries[ip])
	}
	entry.last = now
	entry.Total++
	entry.activity.record(now, d.outcome)
	switch d.outcome {
	case confirmed:
		entry.Confirmed++
	case inferred:
		entry.Inferred++
	default:
		return
	}
	primary := storage.DisplaySource(d.source)
	// A series of removed/replaced sources must not grow counters forever.
	if len(entry.Filters) >= 64 && entry.Filters[primary] == 0 {
		primary = "Other filters"
	}
	entry.Filters[primary]++
	labels := make([]string, 0, len(d.matches))
	for _, source := range d.matches {
		labels = append(labels, storage.DisplaySource(source))
	}
	if len(entry.Events) >= s.cfg.Dashboard.HistorySize {
		delete(s.requests, entry.Events[0].Token)
		entry.Events = slices.Delete(entry.Events, 0, 1)
	}
	entry.Events = append(entry.Events, blockedEvent{At: now, Domain: strings.TrimSuffix(name, "."), Reason: strings.Join(labels, ", "), Inferred: d.outcome == inferred, EDE: d.ede, Cause: causeOf(d), Alias: d.alias, Scheduled: d.scheduled})
}

func (s *peerStore) snapshot(ip netip.Addr) peerSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.lookup(ip, s.now())
	if entry == nil {
		return peerSnapshot{}
	}
	if s.cfg.Dashboard.Admin.Enabled {
		for i := range entry.Events {
			if entry.Events[i].Token == "" {
				entry.Events[i].Token = rand.Text()
			}
		}
	}
	view := entry.peerSnapshot
	view.Filters = maps.Clone(view.Filters)
	view.Events = slices.Clone(view.Events)
	slices.Reverse(view.Events)
	return view
}

func (s *peerStore) prune() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	return len(s.entries)
}

func (s *peerStore) pruneLocked() {
	now := s.now()
	for ip := range s.entries {
		s.lookup(ip, now)
	}
}

func (s *peerStore) counts() (int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	return len(s.entries), len(s.requests)
}
