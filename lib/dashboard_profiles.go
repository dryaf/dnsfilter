package lib

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/dryaf/dnsfilter/internal/policy"
)

type profilePage struct {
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
	pl := d.proxy.plan(v.Domain, ip)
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

func (d *dashboard) editProfiles(w http.ResponseWriter, r *http.Request, s session) {
	m := d.proxy.manager.Load()
	expected, err := strconv.ParseInt(r.PostForm.Get("revision"), 10, 64)
	if err != nil || expected <= 0 {
		http.Error(w, "Missing revision", http.StatusBadRequest)
		return
	}
	// Textarea submission expands LF to CRLF. Count the same bytes as the
	// preview's normalized YAML, after the encoded request size check.
	raw := strings.ReplaceAll(r.PostForm.Get("document"), "\r\n", "\n")
	if expected != m.Settings().Revision {
		d.profileConflict(w, s, expected, raw)
		return
	}
	switch r.PostForm.Get("action") {
	case "preview", "revise":
		d.reviewProfiles(w, r, s, expected, raw)
	case "apply":
		err := m.ApplyProfiles(r.Context(), raw, expected, r.PostForm.Get("checksum"))
		if errors.Is(err, policy.ErrConflict) {
			d.profileConflict(w, s, expected, raw)
			return
		}
		if err != nil {
			v := adminPage{Tab: "/profiles", CSRF: s.csrf, Settings: policy.Settings{Revision: expected}}
			d.profileEditor(&v)
			v.Document = raw
			v.Problem = "Changes could not be saved. Check the available lists and rules, then preview again."
			renderStatus(w, "admin", v, http.StatusUnprocessableEntity)
			return
		}
		http.Redirect(w, r, "/admin/profiles", http.StatusSeeOther)
	default:
		http.Error(w, "Unknown profile action", http.StatusBadRequest)
	}
}

// Never transfer an approval to a newer revision. Return an editable draft
// alongside the saved document and require a new preview before applying.
func (d *dashboard) profileConflict(w http.ResponseWriter, s session, expected int64, raw string) {
	m := d.proxy.manager.Load()
	v := adminPage{Tab: "/profiles", CSRF: s.csrf, Settings: m.Settings()}
	d.profileEditor(&v)
	v.Document = raw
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
	v.ProfilesEnabled = d.proxy.Config.Profiles.Enabled
	for _, src := range d.proxy.manager.Load().Sources() {
		if src.Enabled && src.Active != 0 {
			v.ActiveLists = append(v.ActiveLists, src.Name)
		}
	}
}

func (d *dashboard) reviewProfiles(w http.ResponseWriter, r *http.Request, s session, expected int64, raw string) {
	v := adminPage{Tab: "/profiles", CSRF: s.csrf, Settings: policy.Settings{Revision: expected}}
	d.profileEditor(&v)
	v.Document = raw
	if r.PostForm.Get("action") == "revise" {
		renderPage(w, "admin", v)
		return
	}
	review, err := d.proxy.manager.Load().PreviewProfiles(raw)
	if err != nil {
		v.Problem = err.Error()
		renderStatus(w, "admin", v, http.StatusUnprocessableEntity)
		return
	}
	if expected != review.Revision {
		d.profileConflict(w, s, expected, raw)
		return
	}
	v.Review = &review
	v.Document = review.Document
	renderPage(w, "admin", v)
}
