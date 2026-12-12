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
	policy.Settings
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
		v.Rules = m.Rules()
		if raw := r.URL.Query().Get("domain"); raw != "" {
			v.Domain, err = policy.Canonical(raw)
			if err != nil {
				http.Error(w, "Enter a valid domain with at least two labels.", http.StatusBadRequest)
				return
			}
			plan := d.proxy.plan(v.Domain)
			v.Match, v.Whitelisted = plan.decision, plan.whitelist
		}
	case "/diagnostics":
		v.Resolvers = d.proxy.Config.resolverStatus()
		v.Sources = m.Sources()
		v.Database = d.db.Metrics()
		v.Stats = d.proxy.reporting.metrics()
		v.ObservationMode = d.proxy.Config.Statistics.UpstreamObservations
		if v.ObservationMode {
			v.Observations, err = d.db.Observations(ctx, d.proxy.now())
			v.Observations = v.Observations[:min(len(v.Observations), v.HistoryRows)]
		}
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, "Data unavailable", http.StatusServiceUnavailable)
		return
	}
	renderPage(w, "admin", v)
}

func (d *dashboard) edit(w http.ResponseWriter, r *http.Request, s session) {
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
	case "enable", "disable", "rollback":
		err = m.Edit(r.Context(), expected, []string{action, name})
	case "history":
		target = "/admin/diagnostics"
		err = m.Edit(r.Context(), expected, []string{action, r.PostForm.Get("rows")})
	case "allow", "deny", "revoke":
		args := []string{action, r.PostForm.Get("domain"), r.PostForm.Get("scope")}
		if ttl := r.PostForm.Get("ttl"); ttl != "" {
			args = append(args, ttl)
		}
		target = "/admin/rules"
		err = m.Edit(r.Context(), expected, args)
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
	if errors.Is(err, policy.ErrConflict) {
		http.Error(w, "The policy or source changed. Reload the page and review again.", http.StatusConflict)
		return
	}
	http.Error(w, "Change rejected. Check the input, rule conflicts and source availability. Keep at least one active list in local or hybrid mode.", http.StatusUnprocessableEntity)
}
