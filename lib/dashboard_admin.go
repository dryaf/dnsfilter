package lib

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
)

type resolverStatus struct {
	Protocol, State string
	Checked         int64
}

func (c *Config) resolverStatus() map[string]resolverStatus {
	status := make(map[string]resolverStatus)
	for name, r := range c.Resolvers {
		s := resolverStatus{Protocol: r.Protocol, State: "No exchanges yet"}
		if r.lastExchange != nil {
			s.Checked = r.lastExchange.Load()
		}
		if s.Checked > 0 {
			s.State = "Replied"
		}
		if s.Checked < 0 {
			s.State = "Exchange failed"
			s.Checked = -s.Checked
		}
		status[strings.TrimPrefix(name, "resolver_")] = s
	}
	return status
}

type adminPage struct {
	Health []Finding
	policy.Settings
	profilePage
	rulePage
	CSRF, Tab, Mode string
	Clients         int
	Stats           DecisionMetrics
	CacheHits       uint64
	CacheRate       float64
	Database        storage.Metrics
	Sources         []policy.Source
	Rules           []policy.Rule
	Jobs            []storage.Update
	Preview         *policy.Preview
	Domain          string
	Match           policy.Decision
	Whitelisted     bool
	Resolvers       map[string]resolverStatus
	ObservationMode bool
	Observations    []storage.Observation
	Hours           []storage.Hour
}

func (d *dashboard) adminView(w http.ResponseWriter, r *http.Request, s session) {
	m := d.proxy.manager.Load()
	v := adminPage{Settings: m.Settings(), CSRF: s.csrf, Tab: strings.TrimPrefix(r.URL.Path, "/admin"), Mode: d.proxy.Config.Blocklists.Mode}
	ctx := r.Context()
	var err error
	switch v.Tab {
	case "":
		v.Clients = d.peers.prune()
		v.Stats = d.proxy.reporting.metrics()
		v.CacheHits = v.Stats.cacheHits
		if v.Stats.Admitted > 0 {
			v.CacheRate = 100 * float64(v.CacheHits) / float64(v.Stats.Admitted)
		}
		v.Database = d.db.Metrics()
		v.Sources = m.Sources()
		if d.proxy.Config.Statistics.Hourly {
			v.Hours, err = d.db.RecentHours(ctx, d.proxy.now(), v.HistoryRows)
		}
	case "/lists":
		v.Sources = m.Sources()
		v.Jobs, err = d.db.Updates(ctx, d.proxy.now(), v.HistoryRows)
	case "/rules":
		d.rules(w, r, s, v)
		return
	case "/profiles":
		d.profileEditor(&v)
		doc := m.Snapshot().Profiles()
		v.Document, err = doc.YAML()
		v.overview(doc, d.proxy.Config)
	case "/observations":
		if !d.proxy.Config.Statistics.UpstreamObservations {
			http.NotFound(w, r)
			return
		}
		observations, readErr := d.db.Observations(ctx, d.proxy.now())
		err = readErr
		v.Observations = observations[:min(len(observations), v.HistoryRows)]
	case "/diagnostics", "/diagnose":
		v.Tab = "/diagnostics"
		if r.Method == http.MethodPost {
			if err := d.diagnose(r, &v); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		d.diagnostics(&v)
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "Data unavailable", http.StatusServiceUnavailable)
		return
	}
	if v.Tab == "" || v.Tab == "/diagnostics" {
		v.Health = d.proxy.runtimeReport(d.db).Findings
	}
	renderPage(w, "admin", v)
}

func (d *dashboard) edit(w http.ResponseWriter, r *http.Request, s session, id string) {
	expected, err := strconv.ParseInt(r.PostForm.Get("revision"), 10, 64)
	if err != nil || expected <= 0 {
		http.Error(w, "Missing revision", http.StatusBadRequest)
		return
	}
	m := d.proxy.manager.Load()
	action := r.PostForm.Get("action")
	name := r.PostForm.Get("name")
	target := "/admin/lists"
	switch action {
	case "preview", "refresh":
		d.updateList(w, r, s, expected)
		return
	case "enable", "enable-profiles", "disable", "rollback":
		err = m.Edit(r.Context(), expected, []string{action, name})
	case "history":
		target = "/admin/diagnostics"
		err = m.Edit(r.Context(), expected, []string{action, r.PostForm.Get("rows")})
	case "save-rule", "revoke", "undo-rule":
		d.editRule(w, r, s, id, expected)
		return
	default:
		http.Error(w, "Unknown edit", http.StatusBadRequest)
		return
	}
	if err != nil {
		editError(w, err)
		return
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (d *dashboard) updateList(w http.ResponseWriter, r *http.Request, s session, expected int64) {
	select {
	case d.job <- struct{}{}:
		defer func() { <-d.job }()
	default:
		http.Error(w, "An update is already running", http.StatusTooManyRequests)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 110*time.Second)
	defer cancel()
	m := d.proxy.manager.Load()
	name := r.PostForm.Get("name")
	if r.PostForm.Get("action") == "preview" {
		preview, err := m.Preview(ctx, expected, name)
		if err != nil {
			editError(w, err)
			return
		}
		renderPage(w, "admin", adminPage{Settings: policy.Settings{Revision: expected}, Tab: "/lists", CSRF: s.csrf, Preview: &preview})
		return
	}
	if err := m.ApplyPreview(ctx, expected, name, r.PostForm.Get("checksum")); err != nil {
		editError(w, err)
		return
	}
	http.Redirect(w, r, "/admin/lists", http.StatusSeeOther)
}

func editError(w http.ResponseWriter, err error) {
	if errors.Is(err, policy.ErrDefaultLists) {
		http.Error(w, "Keep at least one default list active. Enable another default list before changing this one.", http.StatusUnprocessableEntity)
		return
	}
	if errors.Is(err, policy.ErrConflict) {
		http.Error(w, "The policy or source changed. Reload the page and review again.", http.StatusConflict)
		return
	}
	http.Error(w, "Change rejected. Check input, rule conflicts and list references. Keep at least one active default list in local or hybrid mode.", http.StatusUnprocessableEntity)
}

func (d *dashboard) diagnostics(v *adminPage) {
	v.Resolvers = d.proxy.Config.resolverStatus()
	v.Sources = d.proxy.manager.Load().Sources()
	v.Database = d.db.Metrics()
	v.Stats = d.proxy.reporting.metrics()
	v.ObservationMode = d.proxy.Config.Statistics.UpstreamObservations
}
