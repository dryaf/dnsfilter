package lib

import (
	"bytes"
	"context"
	"crypto/tls"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/dryaf/dnsfilter/internal/password"
	"github.com/dryaf/dnsfilter/internal/storage"
)

//go:embed web/*.html web/style.css
var pages embed.FS

var dashboardTemplates = template.Must(template.New("pages").Funcs(template.FuncMap{
	"stamp": func(sec int64) string {
		if sec == 0 {
			return "—"
		}
		return time.Unix(sec, 0).UTC().Format("02 Jan 2006 · 15:04 UTC")
	},
	"clock": func(t time.Time) string { return t.UTC().Format("15:04:05") },
	"join":  strings.Join,
	"sum":   func(a, b uint64) uint64 { return a + b },
	"duration": func(d time.Duration) string {
		if d%time.Minute == 0 {
			return fmt.Sprintf("%d min", d/time.Minute)
		}
		return d.String()
	},
}).ParseFS(pages, "web/*.html"))

func renderPage(w http.ResponseWriter, page string, data any) {
	renderStatus(w, page, data, http.StatusOK)
}

func renderStatus(w http.ResponseWriter, page string, data any, status int) {
	var body bytes.Buffer
	if err := dashboardTemplates.ExecuteTemplate(&body, page, data); err != nil {
		http.Error(w, "Unable to render page", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
}

type dashboard struct {
	proxy *DNSFilter
	peers *peerStore
	db    *storage.Store
	auth  *adminAuth
	job   chan struct{}
}

type webListener struct {
	listener net.Listener
	server   *http.Server
}

func (p *DNSFilter) bindWeb(ctx context.Context) ([]webListener, *dashboard, error) {
	cfg := p.Config.Dashboard
	if !cfg.Enabled {
		return nil, nil, nil
	}
	if err := p.Config.validateDashboard(); err != nil {
		return nil, nil, err
	}
	dash := &dashboard{proxy: p, peers: newPeerStore(p.Config, p.now), job: make(chan struct{}, 1)}
	var secure *tls.Config
	if cfg.Admin.Enabled {
		hash, cert, err := loadAdmin(cfg.Admin)
		if err != nil {
			return nil, nil, err
		}
		p.adminLeaf = cert.Leaf
		dash.auth = newAdminAuth(hash, p.now)
		secure = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	}
	var web []webListener
	for _, admin := range []bool{false, true} {
		if admin && secure == nil {
			break
		}
		address := cfg.ListenAddr
		if admin {
			address = cfg.Admin.ListenAddr
		}
		var lc net.ListenConfig
		l, err := lc.Listen(ctx, "tcp", address)
		if err != nil {
			closeWeb(web)
			return nil, nil, fmt.Errorf("dashboard bind: %w", err)
		}
		timeout := 10 * time.Second
		if admin {
			l = tls.NewListener(l, secure)
			timeout = 2 * time.Minute
		}
		server := &http.Server{
			Handler: dash.handler(admin), ErrorLog: log.New(httpDiagnostics{}, "", 0),
			ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: timeout,
			IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384, DisableGeneralOptionsHandler: true,
		}
		web = append(web, webListener{l, server})
	}
	return web, dash, nil
}

func loadAdmin(cfg AdminConfig) (password.Hash, tls.Certificate, error) {
	for _, path := range []string{cfg.PasswordHashFile, cfg.TLSKeyFile, cfg.TLSCertFile} {
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 || ((path == cfg.PasswordHashFile || path == cfg.TLSKeyFile) && info.Mode().Perm()&0o037 != 0) {
			return password.Hash{}, tls.Certificate{}, errors.New("admin files must be readable regular files, with key and hash restricted to owner and optional read-only group")
		}
	}
	data, err := os.ReadFile(cfg.PasswordHashFile)
	if err != nil {
		return password.Hash{}, tls.Certificate{}, errors.New("cannot read admin password hash")
	}
	hash, err := password.Parse(string(data))
	if err != nil {
		return password.Hash{}, tls.Certificate{}, err
	}
	cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return password.Hash{}, tls.Certificate{}, errors.New("cannot load admin TLS certificate and key")
	}
	origin, _ := url.Parse(cfg.Origin)
	host := origin.Hostname()
	if cert.Leaf == nil || cert.Leaf.VerifyHostname(host) != nil || time.Now().Before(cert.Leaf.NotBefore) || !time.Now().Before(cert.Leaf.NotAfter) {
		return password.Hash{}, tls.Certificate{}, errors.New("admin certificate is expired, not yet valid or does not match origin")
	}
	return hash, cert, nil
}

func closeWeb(web []webListener) {
	for _, endpoint := range web {
		_ = endpoint.listener.Close()
	}
}

func (d *dashboard) start(g *errgroup.Group, ctx context.Context, web []webListener) {
	g.Go(func() error {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				d.peers.prune()
				if d.auth != nil {
					d.auth.prune()
				}
			case <-ctx.Done():
				return nil
			}
		}
	})
	for _, endpoint := range web {
		endpoint.server.BaseContext = func(net.Listener) context.Context { return ctx }
		g.Go(func() error {
			if err := endpoint.server.Serve(endpoint.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("dashboard server: %w", err)
			}
			return nil
		})
		g.Go(func() error {
			<-ctx.Done()
			stop, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			if err := endpoint.server.Shutdown(stop); err != nil {
				_ = endpoint.server.Close()
				return err
			}
			return nil
		})
	}
}

func (d *dashboard) handler(admin bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setPageHeaders(w.Header(), admin)
		h := w.Header()
		cfg := d.proxy.Config
		remote, err := netip.ParseAddrPort(r.RemoteAddr)
		ip := remote.Addr().Unmap()
		if err != nil || !cfg.dashboardAllowed(ip) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		canAdmin := cfg.Dashboard.Admin.Enabled && containsIP(cfg.Dashboard.admins, ip)
		if admin && (!canAdmin || r.TLS == nil) {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		if !cfg.Dashboard.validHost(r.Host, admin) {
			http.Error(w, "Unexpected host", http.StatusMisdirectedRequest)
			return
		}
		if !validRoute(w, r, admin) {
			return
		}
		if r.URL.Path == "/style.css" && r.Method == http.MethodGet {
			data, _ := pages.ReadFile("web/style.css")
			h.Set("Content-Type", "text/css; charset=utf-8")
			_, _ = w.Write(data)
			return
		}
		if admin {
			d.admin(w, r, ip)
			return
		}
		d.personal(w, r, ip, canAdmin)
	})
}

func (c DashboardConfig) validHost(host string, admin bool) bool {
	if admin {
		return strings.EqualFold("https://"+host, c.Admin.Origin)
	}
	return host == c.ListenAddr || host == strings.TrimSuffix(c.ListenAddr, ":80")
}

func (d *dashboard) personal(w http.ResponseWriter, r *http.Request, ip netip.Addr, canAdmin bool) {
	cfg := d.proxy.Config.Dashboard
	switch r.URL.Path {
	case "/":
		renderPage(w, "personal", struct {
			peerSnapshot
			Admin bool
			TTL   time.Duration
			Size  int
		}{d.peers.snapshot(ip), canAdmin, cfg.HistoryTTL, cfg.HistorySize})
	case "/admin":
		if canAdmin {
			http.Redirect(w, r, cfg.Admin.Origin+"/admin", http.StatusSeeOther)
			return
		}
		http.Error(w, "Forbidden", http.StatusForbidden)
	default:
		http.NotFound(w, r)
	}
}

func setPageHeaders(h http.Header, admin bool) {
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("Referrer-Policy", "no-referrer")
	if admin {
		h.Set("Referrer-Policy", "same-origin")
	}
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
}

// Validate exact routes without ServeMux's automatic path-cleaning redirects.
func validRoute(w http.ResponseWriter, r *http.Request, admin bool) bool {
	path := r.URL.Path
	method := http.MethodGet
	valid := path == "/admin" || path == "/style.css"
	if admin {
		switch path {
		case "/admin/profiles", "/admin/rules":
			valid = true
			if r.Method == http.MethodPost {
				method = http.MethodPost
			}
		case "/admin/login", "/admin/logout", "/admin/edit", "/admin/diagnose", "/admin/observations":
			valid = true
			method = http.MethodPost
		case "/admin/lists", "/admin/diagnostics":
			valid = true
		}
	} else if path == "/" {
		valid = true
	}
	if !valid || r.URL.EscapedPath() != path {
		http.NotFound(w, r)
		return false
	}
	if r.Method != method {
		w.Header().Set("Allow", method)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}
