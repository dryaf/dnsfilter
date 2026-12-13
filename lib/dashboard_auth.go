package lib

import (
	"crypto/rand"
	"crypto/subtle"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/dryaf/dnsfilter/internal/password"
	"github.com/dryaf/dnsfilter/internal/policy"
)

const adminCookie = "__Host-dnsfilter"
const sessionTTL = 15 * time.Minute

type session struct {
	undo          *changeUndo
	ip            netip.Addr
	expires       time.Time
	csrf          string
	authenticated bool
}

type attemptWindow struct {
	until time.Time
	count int
}

type adminAuth struct {
	mu        sync.Mutex
	hash      password.Hash
	now       func() time.Time
	sessions  map[string]session
	history   []dashboardChange
	failures  map[netip.Addr]attemptWindow
	global    attemptWindow
	verifying chan struct{}
}

func newAdminAuth(hash password.Hash, now func() time.Time) *adminAuth {
	return &adminAuth{hash: hash, now: now, sessions: make(map[string]session), failures: make(map[netip.Addr]attemptWindow), verifying: make(chan struct{}, 1)}
}

func (a *adminAuth) prune() {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	for id, s := range a.sessions {
		if !now.Before(s.expires) {
			delete(a.sessions, id)
		}
	}
	for ip, w := range a.failures {
		if !now.Before(w.until) {
			delete(a.failures, ip)
		}
	}
}

func (a *adminAuth) lookup(r *http.Request, ip netip.Addr) (string, session) {
	cookie, err := r.Cookie(adminCookie)
	if err != nil {
		return "", session{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s := a.sessions[cookie.Value]
	if s.ip != ip || !a.now().Before(s.expires) {
		return "", session{}
	}
	return cookie.Value, s
}

func setSessionCookie(w http.ResponseWriter, id string, seconds int) {
	http.SetCookie(w, &http.Cookie{Name: adminCookie, Value: id, Path: "/", MaxAge: seconds, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

func (a *adminAuth) start(w http.ResponseWriter, ip netip.Addr, old string) (session, bool) {
	a.prune()
	a.mu.Lock()
	defer a.mu.Unlock()
	ttl := 5 * time.Minute
	if old != "" {
		prior, ok := a.sessions[old]
		if !ok || prior.ip != ip || !a.now().Before(prior.expires) {
			return session{}, false
		}
		delete(a.sessions, old)
		ttl = sessionTTL
	}
	if len(a.sessions) >= 256 {
		return session{}, false
	}
	id := rand.Text()
	s := session{ip: ip, expires: a.now().Add(ttl), csrf: rand.Text(), authenticated: old != ""}
	a.sessions[id] = s
	setSessionCookie(w, id, int(ttl/time.Second))
	return s, true
}

func (w *attemptWindow) take(now time.Time, limit int) bool {
	if !now.Before(w.until) {
		*w = attemptWindow{until: now.Add(time.Minute)}
	}
	if w.count >= limit {
		return false
	}
	w.count++
	return true
}

func (a *adminAuth) permit(ip netip.Addr) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	window := a.failures[ip]
	if !window.take(now, 5) || !a.global.take(now, 20) {
		return false
	}
	a.failures[ip] = window
	return true
}

func (a *adminAuth) login(w http.ResponseWriter, r *http.Request, ip netip.Addr, id string) {
	if !a.permit(ip) {
		http.Error(w, "Too many login attempts. Try again in a minute.", http.StatusTooManyRequests)
		return
	}
	select {
	case a.verifying <- struct{}{}:
		defer func() { <-a.verifying }()
	default:
		http.Error(w, "Login busy. Try again shortly.", http.StatusTooManyRequests)
		return
	}
	if !a.hash.Matches(r.PostForm.Get("password")) {
		http.Error(w, "Sign-in failed. Return to the login page to try again.", http.StatusUnauthorized)
		return
	}
	if _, ok := a.start(w, ip, id); !ok {
		http.Error(w, "Login expired", http.StatusForbidden)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (a *adminAuth) logout(w http.ResponseWriter, r *http.Request, id string) {
	a.mu.Lock()
	delete(a.sessions, id)
	a.mu.Unlock()
	setSessionCookie(w, "", -1)
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (d *dashboard) admin(w http.ResponseWriter, r *http.Request, ip netip.Addr) {
	id, s := d.auth.lookup(r, ip)
	if r.Method == http.MethodGet {
		if r.URL.Path == "/admin" && !s.authenticated {
			if id == "" {
				var ok bool
				s, ok = d.auth.start(w, ip, "")
				if !ok {
					http.Error(w, "Too many sessions", http.StatusTooManyRequests)
					return
				}
			}
			renderPage(w, "login", s.csrf)
			return
		}
		if !s.authenticated {
			http.Error(w, "Sign in at /admin", http.StatusUnauthorized)
			return
		}
		d.adminView(w, r, s)
		return
	}
	if id == "" || d.invalidForm(w, r, s) {
		http.Error(w, "Invalid or expired form", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/admin/login" && !s.authenticated {
		d.auth.login(w, r, ip, id)
		return
	}
	if !s.authenticated {
		http.Error(w, "Sign in at /admin", http.StatusUnauthorized)
		return
	}
	d.adminPost(w, r, s, id)
}

func (d *dashboard) adminPost(w http.ResponseWriter, r *http.Request, s session, id string) {
	switch r.URL.Path {
	case "/admin/logout":
		d.auth.logout(w, r, id)
	case "/admin/profiles":
		d.editProfiles(w, r, s, id)
	case "/admin/diagnose", "/admin/rules", "/admin/observations":
		d.adminView(w, r, s)
	case "/admin/edit":
		d.edit(w, r, s, id)
	default:
		http.NotFound(w, r)
	}
}

func (d *dashboard) invalidForm(w http.ResponseWriter, r *http.Request, s session) bool {
	origin := d.proxy.Config.Dashboard.Admin.Origin
	limit := int64(8192)
	if r.URL.Path == "/admin/profiles" {
		// Allow for CRLF normalization and form percent-encoding.
		limit = 6*policy.MaxProfileBytes + 8192
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	return len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != origin || r.ParseForm() != nil ||
		subtle.ConstantTimeCompare([]byte(s.csrf), []byte(r.PostForm.Get("csrf"))) != 1
}
