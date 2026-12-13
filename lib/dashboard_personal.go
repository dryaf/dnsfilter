package lib

import (
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
)

type personalPage struct {
	peerSnapshot
	Activity     activityChart
	Admin        bool
	TTL          time.Duration
	Size         int
	Search, Kind string
	Problem      string
}

func (d *dashboard) personal(w http.ResponseWriter, r *http.Request, ip netip.Addr, canAdmin bool) {
	cfg := d.proxy.Config.Dashboard
	if r.URL.Path == "/admin" {
		if canAdmin {
			http.Redirect(w, r, cfg.Admin.Origin+"/admin", http.StatusSeeOther)
			return
		}
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 2048)
		if len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != "http://"+strings.TrimSuffix(r.Host, ":80") || r.ParseForm() != nil {
			http.Error(w, "Invalid form", http.StatusForbidden)
			return
		}
	}
	if r.URL.Path == "/request" {
		if !cfg.Admin.Enabled {
			http.NotFound(w, r)
			return
		}
		if d.peers.share(ip, r.PostForm.Get("token")) {
			http.Redirect(w, r, "/#recent", http.StatusSeeOther)
			return
		}
	}
	v := personalPage{peerSnapshot: d.peers.snapshot(ip), Admin: canAdmin, TTL: cfg.HistoryTTL, Size: cfg.HistorySize}
	v.Activity = v.activity.chart(d.peers.now())
	switch r.URL.Path {
	case "/request":
		v.Problem = "Could not send this request. Choose a recent block that you haven’t shared yet. Each address can have three pending requests."
		renderStatus(w, "personal", v, http.StatusConflict)
		return
	case "/search":
		if !v.filter(r.PostForm.Get("search"), r.PostForm.Get("kind")) {
			http.Error(w, "Unknown filter", http.StatusBadRequest)
			return
		}
	}
	renderPage(w, "personal", v)
}

func (v *personalPage) filter(search, kind string) bool {
	if kind != "" && kind != confirmed && kind != inferred {
		return false
	}
	v.Search, v.Kind = strings.TrimSpace(search), kind
	needle := strings.ToLower(v.Search)
	v.Events = slices.DeleteFunc(v.Events, func(e blockedEvent) bool {
		return !strings.Contains(strings.ToLower(e.Domain), needle) || (kind != "" && e.Inferred != (kind == inferred))
	})
	return true
}

// Only a token from the caller's own unexpired event can populate the inbox.
// The token and domain leave it together on dismissal, expiry or eviction.
func (s *peerStore) share(ip netip.Addr, token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.lookup(ip, s.now())
	if entry == nil || token == "" {
		return false
	}
	var selected *blockedEvent
	pending := 0
	for i := range entry.Events {
		event := &entry.Events[i]
		if _, ok := s.requests[event.Token]; ok {
			pending++
		}
		if event.Token == token {
			selected = event
		}
	}
	if selected == nil || selected.Requested || pending >= 3 {
		return false
	}
	if s.requests == nil {
		s.requests = make(map[string]string)
	}
	s.requests[token] = selected.Domain
	selected.Requested = true
	return true
}

func (s *peerStore) pending() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	return maps.Clone(s.requests)
}

func (s *peerStore) dismiss(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.requests, token)
}
