package lib

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dryaf/dnsfilter/internal/policy"
)

type profileGuide struct {
	Screen, Field, Target, Notice string
	Advanced, Dirty               bool
	DefaultPrimary, DefaultAds    string
	Roles                         map[string]policy.ResolverEndpoint
	Cards                         []profileCard
	Networks                      []networkRow
	Changes                       []profileChange
	Results                       []trialResult
	Masked                        []string
	Editing                       policy.Profile
	Duplicate                     bool
	NewRule                       rulePage
	Binding                       bindingForm
}

type trialResult struct {
	policy.Selection
	Primary, Ads        string
	Whitelist, CheckAds bool
	Lists               []string
	Match               policy.Decision
}

type profileCard struct {
	policy.Profile
	Status, EffectivePrimary, EffectiveAds string
	Count                                  int
}

type bindingForm struct {
	Kind, Address, Profile, Host, Range string
}

func (v *profilePage) overview(doc policy.ProfileSet, cfg *Config) {
	counts := make(map[string]int)
	for _, a := range doc.Assignments {
		counts[a.Profile]++
	}
	v.Cards = nil
	for _, p := range doc.Profiles {
		row := profileCard{Profile: p, Count: counts[p.ID], EffectivePrimary: p.Primary, EffectiveAds: p.Ads, Status: "Active"}
		if p.Primary == "inherit" {
			row.EffectivePrimary = v.DefaultPrimary
		}
		if p.Ads == "inherit" {
			row.EffectiveAds = v.DefaultAds
		}
		switch {
		case p.Disabled:
			row.Status = "Disabled"
		case !v.ProfilesEnabled:
			row.Status = "Saved, routing off"
		case row.Count == 0:
			row.Status = "Unassigned"
		}
		v.Cards = append(v.Cards, row)
	}
	v.Networks = networkRows(doc, cfg.clientNetworks)
}

func (v profilePage) SelectedList(name string) bool {
	return slices.Contains(v.Editing.Lists, name)
}

func (v *profilePage) fail(field, problem string) bool {
	v.Field, v.Problem = field, problem
	return false
}

// A true result requests validation and re-rendering of the changed draft.
// Navigation and errors keep the old document and cannot trigger Apply.
func (v *profilePage) mutate(doc *policy.ProfileSet, form url.Values, now time.Time) bool {
	action, target, _ := strings.Cut(form.Get("action"), ":")
	v.Target = target
	switch action {
	case "new":
		v.Screen = "profile"
		v.Editing = policy.Profile{Primary: "inherit", Ads: "inherit"}
		return false
	case "save-profile":
		return v.saveProfile(doc, form)
	case "assign", "change", "remove-assignment", "save-assignment", "choose":
		return v.assignment(doc, action, form)
	case "save-rule":
		v.Target = form.Get("target")
	}
	return v.profileAction(doc, form, now, action)
}

func (v *profilePage) profileAction(doc *policy.ProfileSet, form url.Values, now time.Time, action string) bool {
	id, index, _ := strings.Cut(v.Target, ":")
	i := profilePosition(doc.Profiles, id)
	if i < 0 {
		return v.fail("", "Choose a profile in this draft.")
	}
	p := &doc.Profiles[i]
	v.Target = id
	switch action {
	case "edit", "copy":
		v.Screen, v.Editing = "profile", *p
		if action == "copy" {
			v.Duplicate = true
			v.Editing.ID = ""
		}
		return false
	case "toggle":
		p.Disabled = !p.Disabled
	case "delete":
		for _, a := range doc.Assignments {
			if a.Profile == id {
				return v.fail("assignments", "Reassign or remove all assignments for "+id+" before deleting it.")
			}
		}
		doc.Profiles = slices.Delete(doc.Profiles, i, i+1)
	case "rule":
		v.Screen = "rule"
		v.NewRule = rulePage{TTL: "15m", Scope: "exact"}
		return false
	case "save-rule":
		return v.addRule(p, form, now)
	case "remove-rule":
		pos, err := strconv.Atoi(index)
		if err != nil || pos < 0 || pos >= len(p.Rules) {
			return v.fail("", "Choose a rule in this profile.")
		}
		p.Rules = slices.Delete(p.Rules, pos, pos+1)
	default:
		return v.fail("", "Unknown draft action.")
	}
	return true
}

func profilePosition(profiles []policy.Profile, id string) int {
	return slices.IndexFunc(profiles, func(p policy.Profile) bool { return p.ID == id })
}

func (v *profilePage) saveProfile(doc *policy.ProfileSet, form url.Values) bool {
	v.Screen, v.Target = "profile", form.Get("target")
	v.Duplicate = form.Get("copy") == "yes"
	p := policy.Profile{ID: strings.TrimSpace(form.Get("id")), Primary: form.Get("primary"), Ads: form.Get("ads"), Disabled: form.Get("disabled") == "yes"}
	if p.Ads == "local" || p.Ads == "hybrid" {
		p.Lists = form["lists"]
	}
	v.Editing = p
	v.Field = "id"
	pos := profilePosition(doc.Profiles, v.Target)
	if v.Target != "" {
		if pos < 0 {
			return v.fail("id", "The original profile is missing.")
		}
		p.Rules = doc.Profiles[pos].Rules
		if !v.Duplicate {
			p.ID = v.Target
		}
	}
	if v.Target == "" || v.Duplicate {
		if profilePosition(doc.Profiles, p.ID) >= 0 || p.ID == "default" {
			return v.fail("id", "Choose an unused ID. The gateway reserves default.")
		}
		doc.Profiles = append(doc.Profiles, p)
	} else {
		doc.Profiles[pos] = p
	}
	if (p.Ads == "local" || p.Ads == "hybrid") && len(p.Lists) == 0 {
		return v.fail("lists", "Choose at least one active list for local or hybrid filtering.")
	}
	v.Notice = "Profile " + p.ID + " updated in the draft."
	return true
}

func (v *profilePage) addRule(p *policy.Profile, form url.Values, now time.Time) bool {
	v.Screen = "rule"
	v.NewRule = ruleDraft(form)
	r, problem := v.NewRule.change(false, now)
	if problem != "" {
		field := "domain"
		switch {
		case r.Domain == "":
		case r.Scope != "suffix" && r.Scope != "exact":
			field = "scope"
		case r.Action != "allow" && r.Action != "deny":
			field = "decision"
		case v.NewRule.Started():
			field = "schedule"
		default:
			field = "ttl"
		}
		return v.fail(field, problem)
	}
	for _, existing := range p.Rules {
		if existing.Domain == r.Domain && existing.Scope == r.Scope {
			return v.fail("domain", "This domain already has a rule with the same scope. Remove that rule first.")
		}
	}
	p.Rules = append(p.Rules, r)
	return true
}

func (v *profilePage) assignment(doc *policy.ProfileSet, action string, form url.Values) bool {
	v.Screen = "assignment"
	if action == "assign" {
		v.Binding = bindingForm{Kind: "device", Profile: v.Target}
		v.Target = ""
		return false
	}
	choice := ""
	if action == "choose" {
		choice = v.Target
	}
	if action == "save-assignment" || action == "choose" {
		v.Target = form.Get("target")
	}
	idx := -1
	if v.Target != "" {
		idx = slices.IndexFunc(doc.Assignments, func(a policy.Assignment) bool { return a.CIDR == v.Target })
		if idx < 0 {
			return v.fail("address", "Choose an assignment in this draft.")
		}
	}
	switch action {
	case "remove-assignment", "change":
		if idx < 0 {
			return v.fail("address", "Choose an existing assignment.")
		}
		if action == "remove-assignment" {
			doc.Assignments = slices.Delete(doc.Assignments, idx, idx+1)
			return true
		}
		v.Binding = bindingForm{Kind: "network", Address: v.Target, Profile: doc.Assignments[idx].Profile}
		if p := netip.MustParsePrefix(v.Target); p.IsSingleIP() {
			v.Binding.Kind, v.Binding.Address = "device", p.Addr().String()
		}
		return false
	}
	return v.saveAssignment(doc, form, choice, idx)
}

func (v *profilePage) saveAssignment(doc *policy.ProfileSet, form url.Values, choice string, idx int) bool {
	v.Binding = bindingForm{Kind: form.Get("kind"), Address: strings.TrimSpace(form.Get("address")), Profile: form.Get("profile")}
	cidr, problem := v.Binding.prefix(choice)
	if problem != "" {
		return v.fail("address", problem)
	}
	if v.Binding.Profile != "default" && profilePosition(doc.Profiles, v.Binding.Profile) < 0 {
		return v.fail("profile", "Choose a profile or the gateway default.")
	}
	for i, existing := range doc.Assignments {
		if i != idx && existing.CIDR == cidr {
			return v.fail("address", cidr+" already has an assignment. Edit it instead.")
		}
	}
	a := policy.Assignment{CIDR: cidr, Profile: v.Binding.Profile}
	if idx < 0 {
		doc.Assignments = append(doc.Assignments, a)
	} else {
		doc.Assignments[idx] = a
	}
	v.Notice = fmt.Sprintf("Draft assignment • %s → %s", cidr, a.Profile)
	return true
}

func (b *bindingForm) prefix(choice string) (string, string) {
	if b.Kind == "device" {
		ip, err := netip.ParseAddr(b.Address)
		if err != nil || ip.Zone() != "" {
			return "", "Enter one IP without a prefix, or select Network."
		}
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()).String(), ""
	}
	p, err := netip.ParsePrefix(b.Address)
	if b.Kind != "network" || err != nil || p.Addr().Is4In6() {
		return "", "Enter a network and prefix such as 10.99.0.0/24 or fd99::/64."
	}
	if p != p.Masked() {
		b.Host = netip.PrefixFrom(p.Addr(), p.Addr().BitLen()).String()
		b.Range = p.Masked().String()
		if choice != b.Host && choice != b.Range {
			return "", "This IP is inside the network. Choose one device or the entire range."
		}
		return choice, ""
	}
	return p.String(), ""
}
