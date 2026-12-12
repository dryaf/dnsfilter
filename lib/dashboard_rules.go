package lib

import (
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/dryaf/dnsfilter/internal/policy"
)

// One undo per authenticated session. Never trust a client-supplied prior rule.
type ruleUndo struct {
	Revision      int64
	Change, Prior policy.Rule
}

type rulePage struct {
	Undo                             *ruleUndo
	CheckProblem, RuleProblem        string
	RuleDomain, Decision, Scope, TTL string
	Permanent                        bool
}

func (d *dashboard) rules(w http.ResponseWriter, r *http.Request, s session, v adminPage) {
	v.Rules = d.proxy.manager.Load().Rules()
	v.TTL = "15m"
	if s.undo != nil && s.undo.Revision == v.Revision {
		v.Undo = s.undo
	}
	if r.Method == http.MethodPost {
		name, err := policy.Canonical(strings.TrimSpace(r.PostForm.Get("domain")))
		if err != nil {
			v.CheckProblem = "Enter a domain such as example.org."
			renderStatus(w, "admin", v, http.StatusUnprocessableEntity)
			return
		}
		v.Domain, v.RuleDomain = name, name
		plan := d.proxy.plan(name, netip.Addr{})
		v.Match, v.Whitelisted = plan.decision, plan.whitelist
	}
	renderPage(w, "admin", v)
}

func ruleDraft(form url.Values) rulePage {
	return rulePage{
		RuleDomain: strings.TrimSpace(form.Get("domain")),
		Decision:   form.Get("decision"), Scope: form.Get("scope"),
		TTL: strings.TrimSpace(form.Get("ttl")), Permanent: form.Get("permanent") == "yes",
	}
}

func (v rulePage) change(revoke bool, now time.Time) (policy.Rule, string) {
	name, err := policy.Canonical(v.RuleDomain)
	if err != nil {
		return policy.Rule{}, "Enter a domain such as example.org."
	}
	r := policy.Rule{Domain: name, Scope: v.Scope, Action: v.Decision}
	if r.Scope != "exact" && r.Scope != "suffix" {
		return r, "Choose this domain or this domain and its subdomains."
	}
	if revoke {
		r.Action = "revoke"
		return r, ""
	}
	if r.Action != "allow" && r.Action != "deny" {
		return r, "Choose Allow or Block before saving."
	}
	if !v.Permanent {
		ttl, err := time.ParseDuration(v.TTL)
		if err != nil || ttl < time.Second {
			return r, "Enter a duration of at least one second, such as 15m or 1h, or explicitly choose Permanent."
		}
		r.Expires = now.Add(ttl).Unix()
	}
	return r, ""
}

func (d *dashboard) editRule(w http.ResponseWriter, r *http.Request, s session, id string, expected int64) {
	m := d.proxy.manager.Load()
	action := r.PostForm.Get("action")
	v := adminPage{Tab: "/rules", CSRF: s.csrf, rulePage: ruleDraft(r.PostForm)}
	now := d.proxy.now()
	var change policy.Rule
	if action == "undo-rule" {
		if s.undo == nil || s.undo.Revision != expected {
			editError(w, policy.ErrConflict)
			return
		}
		change = s.undo.Prior
		if change.Expires != 0 && change.Expires <= now.Unix() {
			change.Action = "revoke"
		}
	} else {
		change, v.RuleProblem = v.change(action == "revoke", now)
	}
	status := http.StatusUnprocessableEntity
	if v.RuleProblem == "" {
		prior, err := m.ChangeRule(r.Context(), expected, change)
		if err == nil {
			var undo *ruleUndo
			if action != "undo-rule" {
				undo = &ruleUndo{Revision: expected + 1, Change: change, Prior: prior}
			}
			d.auth.setUndo(id, undo)
			http.Redirect(w, r, "/admin/rules", http.StatusSeeOther)
			return
		}
		if errors.Is(err, policy.ErrConflict) {
			status = http.StatusConflict
			v.RuleProblem = "Policy changed. Review the current rules before saving again."
		} else {
			v.RuleProblem = "Could not save this rule. Check for an opposite rule with the same scope and revoke it first."
		}
	}
	if action != "save-rule" {
		v.rulePage = rulePage{TTL: "15m", RuleProblem: v.RuleProblem}
	}
	v.Settings, v.Rules = m.Settings(), m.Rules()
	renderStatus(w, "admin", v, status)
}

func (a *adminAuth) setUndo(id string, undo *ruleUndo) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s, ok := a.sessions[id]; ok && s.authenticated {
		s.undo = undo
		a.sessions[id] = s
	}
}
