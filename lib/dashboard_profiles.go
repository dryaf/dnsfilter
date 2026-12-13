package lib

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/dryaf/dnsfilter/internal/policy"
)

type profilePage struct {
	TestAt string
	profileGuide
	Problem                                          string
	ActiveLists                                      []string
	ProfilesEnabled                                  bool
	Document                                         string
	CurrentDocument                                  string
	PreviousRevision                                 int64
	Review                                           *policy.ProfilePreview
	ExampleIP, EffectiveID, Network, Primary, AdMode string
	ListIDs                                          []string
	Refused                                          bool
}

// Diagnose an operator-supplied hypothetical address. Never read the peer
// store or send queries to an upstream when simulating a policy.
func (d *dashboard) diagnose(r *http.Request, v *adminPage) error {
	ip, err := netip.ParseAddr(strings.TrimSpace(r.PostForm.Get("address")))
	if err != nil || ip.Zone() != "" {
		return errors.New("enter an IPv4 or IPv6 address")
	}
	ip = ip.Unmap()
	v.ExampleIP = ip.String()
	v.Domain, err = policy.Canonical(strings.TrimSpace(r.PostForm.Get("domain")))
	if err != nil {
		return errors.New("enter a valid domain with at least two labels")
	}
	if !d.proxy.Config.allowsClient(&net.UDPAddr{IP: ip.AsSlice()}) {
		v.Refused = true
		return nil
	}
	now, err := v.simulationTime(r.PostForm, d.proxy.now())
	if err != nil {
		return err
	}
	pl := d.proxy.Config.planAt(d.proxy.manager.Load().Snapshot(), v.Domain, ip, now)
	v.EffectiveID = pl.profile.ID
	if pl.profile.Prefix.IsValid() {
		v.Network = pl.profile.Prefix.String()
	}
	v.Primary = resolverForRole[pl.primary]
	v.AdMode = pl.mode
	if pl.public {
		v.ListIDs = pl.snapshot.ListIDs(pl.profile)
	}
	v.Match = pl.decision
	v.Whitelisted = pl.whitelist
	return nil
}

func (d *dashboard) editProfiles(w http.ResponseWriter, r *http.Request, s session, id string) {
	m := d.proxy.manager.Load()
	expected, err := strconv.ParseInt(r.PostForm.Get("revision"), 10, 64)
	if err != nil || expected <= 0 {
		http.Error(w, "Missing revision", http.StatusBadRequest)
		return
	}
	// Textarea submission expands LF to CRLF. Count the same bytes as the
	// preview's normalized YAML, after the encoded request size check.
	raw := strings.ReplaceAll(r.PostForm.Get("document"), "\r\n", "\n")
	action := r.PostForm.Get("action")
	if len(r.PostForm["action"]) != 1 || len(r.PostForm["document"]) != 1 {
		http.Error(w, "Supply one document and one action", http.StatusBadRequest)
		return
	}
	if action == "apply" {
		d.applyProfiles(w, r, s, id, expected, raw)
		return
	}
	v := adminPage{Tab: "/profiles", CSRF: s.csrf, Settings: policy.Settings{Revision: expected}}
	d.profileEditor(&v)
	v.Document = raw
	if action == "yaml" || (action == "revise" && r.PostForm.Get("editor") != "guided") {
		v.Screen = "yaml"
	} else {
		d.prepareEditor(&v, r.PostForm)
	}
	if expected != m.Settings().Revision {
		d.staleDraft(w, s, &v, action, raw)
		return
	}
	if v.Problem != "" {
		renderStatus(w, "admin", v, http.StatusUnprocessableEntity)
		return
	}
	renderPage(w, "admin", v)
}

func (d *dashboard) staleDraft(w http.ResponseWriter, s session, v *adminPage, action, raw string) {
	// Keep invalid fields until the operator can correct them. The old
	// revision forces a comparison on the next submission.
	if v.Problem != "" && (v.Screen == "profile" || v.Screen == "rule" || v.Screen == "assignment") {
		v.Problem += " The policy also changed. Correct the draft to compare it with the saved version."
		renderStatus(w, "admin", v, http.StatusConflict)
		return
	}
	// Preserve the submitted text for read-only actions, and the complete
	// modified draft for successful row edits. Neither carries approval.
	switch action {
	case "preview", "revise", "test", "guided":
		v.Document = raw
	}
	d.profileConflict(w, s, v.Revision, v.Document)
}

func (d *dashboard) applyProfiles(w http.ResponseWriter, r *http.Request, s session, id string, expected int64, raw string) {
	m := d.proxy.manager.Load()
	prior, saveErr := m.Snapshot().Profiles().YAML()
	err := m.ApplyProfiles(r.Context(), raw, expected, r.PostForm.Get("checksum"))
	if errors.Is(err, policy.ErrConflict) {
		d.profileConflict(w, s, expected, raw)
		return
	}
	if err != nil {
		v := adminPage{Tab: "/profiles", CSRF: s.csrf, Settings: policy.Settings{Revision: expected}}
		d.profileEditor(&v)
		v.Screen, v.Document = "yaml", raw
		v.Problem = "Changes could not be saved. Check the available lists and rules, then preview again."
		if errors.Is(err, policy.ErrExpiredProfileRule) {
			v.Problem = err.Error() + ". Remove or renew this rule and preview again."
		}
		if r.PostForm.Get("editor") == "guided" {
			if view, reviewErr := m.ReviewProfiles(raw); reviewErr == nil {
				v.Screen, v.Dirty = "", true
				v.overview(view.Draft(), d.proxy.Config)
			}
		}
		renderStatus(w, "admin", v, http.StatusUnprocessableEntity)
		return
	}
	var inverse *changeUndo
	if saveErr == nil {
		inverse = &changeUndo{Profiles: prior}
	}
	d.auth.changed(id, expected, "Applied profiles and network assignments", inverse)
	http.Redirect(w, r, "/admin/profiles", http.StatusSeeOther)
}

// Never transfer an approval to a newer revision. Return an editable draft
// alongside the saved document and require a new preview before applying.
func (d *dashboard) profileConflict(w http.ResponseWriter, s session, expected int64, raw string) {
	m := d.proxy.manager.Load()
	v := adminPage{Tab: "/profiles", CSRF: s.csrf, Settings: m.Settings()}
	d.profileEditor(&v)
	v.Screen, v.Document = "yaml", raw
	v.PreviousRevision = expected
	v.Problem = "Your changes were not applied. Compare your draft with the saved configuration, then review again."
	saved, err := m.Snapshot().Profiles().YAML()
	if err != nil {
		v.Problem = "Your changes were not applied. Copy your draft before reloading the saved configuration."
	}
	v.CurrentDocument = saved
	renderStatus(w, "admin", v, http.StatusConflict)
}

func (d *dashboard) profileEditor(v *adminPage) {
	cfg := d.proxy.Config
	v.ProfilesEnabled = cfg.Profiles.Enabled
	v.DefaultPrimary, v.DefaultAds = cfg.defaultPrimary(), cfg.defaultAds()
	v.Roles = cfg.ProfileOptions().Resolvers
	for _, src := range d.proxy.manager.Load().Sources() {
		if src.Enabled && src.Active != 0 && src.Entries > 0 {
			v.ActiveLists = append(v.ActiveLists, src.Name)
		}
	}
}

// A single form carries the complete draft through each step. A row edit
// never trusts a separate client-supplied "saved" policy or writes state.
func (d *dashboard) prepareEditor(v *adminPage, form url.Values) {
	m := d.proxy.manager.Load()
	view, err := m.ReviewProfiles(v.Document)
	if err != nil {
		v.Screen, v.Problem, v.Field = "yaml", err.Error(), "document"
		return
	}
	action := form.Get("action")
	v.Advanced = form.Get("editor") != "guided"
	switch action {
	case "preview", "test":
		d.showReview(v, view, form)
	case "guided", "revise":
		v.Masked = view.Masked
	default:
		doc := view.Draft()
		v.Dirty = changed(view)
		v.overview(doc, d.proxy.Config)
		if !v.mutate(&doc, form, d.proxy.now()) {
			return
		}
		raw, err := doc.YAML()
		if err == nil {
			view, err = m.ReviewProfiles(raw)
		}
		if err != nil {
			v.Problem, v.Notice = err.Error(), ""
			return
		}
		v.Screen, v.Field = "", ""
		if action == "save-rule" {
			d.showReview(v, view, form)
			return
		}
	}
	v.Document = view.Document
	v.Dirty = changed(view)
	if !v.Dirty {
		v.Notice = ""
	}
	v.overview(view.Draft(), d.proxy.Config)
}

func changed(view policy.ProfileReview) bool {
	saved, err := view.Saved.Profiles().YAML()
	return err != nil || saved != view.Document
}

func (d *dashboard) showReview(v *adminPage, view policy.ProfileReview, form url.Values) {
	v.Review, v.Document = &view.ProfilePreview, view.Document
	v.Masked = view.Masked
	doc := view.Draft()
	v.overview(doc, d.proxy.Config)
	v.Changes = changes(view.Saved.Profiles(), doc)
	instant := d.proxy.now()
	if err := view.CheckExpiry(instant); err != nil {
		v.Problem = err.Error() + ". Choose Keep editing and remove the expired rule."
		return
	}
	if form.Get("action") != "test" {
		return
	}
	v.ExampleIP = strings.TrimSpace(form.Get("address"))
	v.Domain = strings.TrimSpace(form.Get("domain"))
	ip, err := netip.ParseAddr(v.ExampleIP)
	if err != nil || ip.Zone() != "" {
		v.Field, v.Problem = "address", "Enter a single IPv4 or IPv6 address."
		return
	}
	ip = ip.Unmap()
	if !d.proxy.Config.allowsClient(&net.UDPAddr{IP: ip.AsSlice()}) {
		v.Refused = true
		return
	}
	if v.Domain != "" {
		name, err := policy.Canonical(v.Domain)
		if err != nil {
			v.Field, v.Problem = "domain", "Enter a valid domain such as example.org or leave it empty."
			return
		}
		v.Domain = name
	}
	now, err := v.simulationTime(form, instant)
	if err != nil {
		v.Field, v.Problem = "at", err.Error()
		return
	}
	for _, snap := range []*policy.Snapshot{view.Saved, view.Proposed} {
		pl := d.proxy.Config.planAt(snap, v.Domain, ip, now)
		row := trialResult{Selection: pl.profile, Primary: pl.primary, Ads: pl.mode, Whitelist: pl.whitelist, Match: pl.decision, CheckAds: pl.ads}
		if pl.public {
			row.Lists = snap.ListIDs(pl.profile)
		}
		v.Results = append(v.Results, row)
	}
}
