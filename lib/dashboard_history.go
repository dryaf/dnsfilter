package lib

import (
	"cmp"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/dryaf/dnsfilter/internal/policy"
)

// Keep summaries separate from the inverse, which belongs only to the editing
// session. Never put the old profile document in a page or a hidden field.
type dashboardChange struct {
	Revision, At int64
	Summary      string
}

type changeUndo struct {
	Revision int64
	Rule     *ruleUndo
	Profiles string
	List     string
	Scope    *savedScope
	Rows     int
}

func (a *adminAuth) changed(id string, expected int64, summary string, inverse *changeUndo) {
	a.mu.Lock()
	defer a.mu.Unlock()
	rev := expected + 1
	a.history = append(a.history, dashboardChange{rev, a.now().Unix(), summary})
	// Concurrent HTTP responses may finish in a different order than commits.
	slices.SortFunc(a.history, func(x, y dashboardChange) int { return cmp.Compare(y.Revision, x.Revision) })
	a.history = a.history[:min(len(a.history), 50)]
	if s, ok := a.sessions[id]; ok && s.authenticated && a.history[0].Revision == rev {
		if inverse != nil {
			inverse.Revision = rev
		}
		s.undo = inverse
		a.sessions[id] = s
	}
}

func (s session) undoRevision(rev int64) int64 {
	if s.undo != nil && s.undo.Revision == rev {
		return rev
	}
	return 0
}

func (a *adminAuth) changes(limit int) []dashboardChange {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.history[:min(len(a.history), limit)])
}

func (d *dashboard) undoChange(w http.ResponseWriter, r *http.Request, s session, id string, expected int64) {
	u := s.undo
	if u == nil || u.Revision != expected || (r.PostForm.Get("action") == "undo-rule" && u.Rule == nil) {
		editError(w, policy.ErrConflict)
		return
	}
	m := d.proxy.manager.Load()
	ctx := r.Context()
	var err error
	switch {
	case u.Rule != nil:
		prior := u.Rule.Prior
		if prior.Expires != 0 && prior.Expires <= d.proxy.now().Unix() {
			prior.Action = "revoke"
		}
		_, err = m.ChangeRule(ctx, expected, prior)
	case u.Profiles != "":
		var v policy.ProfilePreview
		v, err = m.PreviewProfiles(u.Profiles)
		if err == nil {
			err = m.ApplyProfiles(ctx, u.Profiles, expected, v.Checksum)
		}
	case u.Scope != nil:
		err = m.RestoreScope(ctx, expected, u.Scope.Name, u.Scope.Enabled, u.Scope.ProfilesOnly)
	case u.List != "":
		err = m.Edit(ctx, expected, []string{"rollback", u.List})
	case u.Rows != 0:
		err = m.Edit(ctx, expected, []string{"history", strconv.Itoa(u.Rows)})
	default:
		err = policy.ErrConflict
	}
	if err != nil {
		editError(w, err)
		return
	}
	d.auth.changed(id, expected, fmt.Sprintf("Undid revision %d", expected), nil)
	target := "/admin/history"
	if r.PostForm.Get("action") == "undo-rule" {
		target = "/admin/rules"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

type savedScope struct {
	Name                  string
	Enabled, ProfilesOnly bool
}

func listChange(action string, old policy.Source) (string, *changeUndo) {
	if action == "rollback" {
		return fmt.Sprintf("Restored %s to list revision %d", old.Name, old.Previous), &changeUndo{List: old.Name}
	}
	labels := map[string]string{"disable": "Disabled ", "enable": "Enabled for default policy · ", "enable-profiles": "Enabled for profiles only · "}
	return labels[action] + old.Name, &changeUndo{Scope: &savedScope{old.Name, old.Enabled, old.ProfilesOnly}}
}
