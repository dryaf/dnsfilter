package policy

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// ResolverEndpoint captures the configured destination without runtime state.
type ResolverEndpoint struct {
	Protocol, Addr, URL, TLSServerName string
}

// ProfileOptions binds approvals to the gateway policy inherited by profiles.
type ProfileOptions struct {
	Enabled                   bool
	Resolvers                 map[string]ResolverEndpoint
	Primary, Ads              string
	Whitelist, AllowedClients []string
}

// ProfileSet is a complete, replaceable policy document. Both collections are required.
type ProfileSet struct {
	Profiles    []Profile    `yaml:"profiles" json:"profiles"`
	Assignments []Assignment `yaml:"assignments" json:"assignments"`
}

// Profile overrides parts of the default policy, never client access.
type Profile struct {
	ID       string   `yaml:"id" json:"id"`
	Disabled bool     `yaml:"disabled,omitempty" json:"disabled,omitempty"`
	Primary  string   `yaml:"primary" json:"primary"`
	Ads      string   `yaml:"ads" json:"ads"`
	Lists    []string `yaml:"lists,omitempty" json:"lists,omitempty"`
	Rules    []Rule   `yaml:"rules,omitempty" json:"rules,omitempty"`
}

// Assignment binds one unique network to a profile or the built-in default.
type Assignment struct {
	CIDR    string `yaml:"cidr" json:"cidr"`
	Profile string `yaml:"profile" json:"profile"`
}

// Selection is the immutable routing and matching context for one request.
type Selection struct {
	ID           string
	Revision     uint64
	Primary, Ads string
	Prefix       netip.Prefix
	rules        map[key]Rule
	lists        map[string]bool
}

type profileIndex struct {
	document ProfileSet
	byID     map[string]Selection
	prefixes map[netip.Prefix]string
	lengths  []int
	enabled  bool
}

// Select returns the most specific assignment. A disabled winner explicitly
// falls back to default, even when a broader network has a different profile.
func (s *Snapshot) Select(ip netip.Addr) Selection {
	fallback := Selection{ID: "default"}
	if s == nil || s.profiles == nil || !s.profiles.enabled || !ip.IsValid() {
		return fallback
	}
	idx := s.profiles
	ip = ip.Unmap()
	for _, bits := range idx.lengths {
		if bits > ip.BitLen() {
			continue
		}
		prefix := netip.PrefixFrom(ip, bits).Masked()
		id, ok := idx.prefixes[prefix]
		if !ok {
			continue
		}
		selected, ok := idx.byID[id]
		if !ok {
			selected = fallback
		}
		selected.Prefix = prefix
		return selected
	}
	return fallback
}

func compileProfiles(doc ProfileSet, opts ProfileOptions, sources []Source, old *profileIndex) (*profileIndex, error) {
	if doc.Profiles == nil || doc.Assignments == nil {
		return nil, errors.New("both profiles and assignments are required (use [] to clear)")
	}
	idx := &profileIndex{document: doc, enabled: opts.Enabled, byID: make(map[string]Selection), prefixes: make(map[netip.Prefix]string)}
	active := make(map[string]bool)
	for _, src := range sources {
		active[src.Name] = src.Enabled && src.Active != 0 && src.Entries > 0
	}
	known := map[string]bool{"default": true}
	for i := range doc.Profiles {
		p := &doc.Profiles[i]
		if p.ID == "" || len(p.ID) > 64 || known[p.ID] || strings.Trim(p.ID, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
			return nil, errors.New("use unique lowercase profile IDs with letters, digits, - or _ (default is reserved)")
		}
		known[p.ID] = true
		selected, err := p.compile(opts, active)
		if err != nil {
			return nil, fmt.Errorf("profile %s: %w", p.ID, err)
		}
		if !p.Disabled {
			selected.Revision = profileRevision(old, selected)
			idx.byID[p.ID] = selected
		}
	}
	if err := idx.assign(known); err != nil {
		return nil, err
	}
	return idx, nil
}

func profileRevision(old *profileIndex, next Selection) uint64 {
	if old != nil {
		prev, ok := old.byID[next.ID]
		if ok && prev.Primary == next.Primary && prev.Ads == next.Ads && maps.Equal(prev.rules, next.rules) && maps.Equal(prev.lists, next.lists) {
			return prev.Revision
		}
	}
	return generation.Add(1)
}

func (idx *profileIndex) assign(known map[string]bool) error {
	for i := range idx.document.Assignments {
		a := &idx.document.Assignments[i]
		prefix, err := netip.ParsePrefix(a.CIDR)
		if err != nil || prefix.Addr().Is4In6() {
			return fmt.Errorf("invalid network %q (use IPv4 syntax for mapped addresses)", a.CIDR)
		}
		prefix = prefix.Masked()
		a.CIDR = prefix.String()
		if _, ok := idx.prefixes[prefix]; ok {
			return fmt.Errorf("duplicate network %s", prefix)
		}
		if !known[a.Profile] {
			return fmt.Errorf("unknown profile %q", a.Profile)
		}
		idx.prefixes[prefix] = a.Profile
		if !slices.Contains(idx.lengths, prefix.Bits()) {
			idx.lengths = append(idx.lengths, prefix.Bits())
		}
	}
	slices.Sort(idx.lengths)
	slices.Reverse(idx.lengths)
	return nil
}

func (p *Profile) compile(opts ProfileOptions, active map[string]bool) (Selection, error) {
	if p.Primary == "" {
		p.Primary = "inherit"
	}
	if p.Ads == "" {
		p.Ads = "inherit"
	}
	sel := Selection{ID: p.ID, Primary: p.Primary, Ads: p.Ads, rules: make(map[key]Rule)}
	if err := p.validateRoles(opts); err != nil {
		return sel, err
	}
	local := p.Ads == "local" || p.Ads == "hybrid"
	if local != (len(p.Lists) > 0) {
		return sel, errors.New("local and hybrid require explicit lists, other modes take none")
	}
	if local {
		sel.lists = make(map[string]bool)
	}
	for _, id := range p.Lists {
		if !active[id] || sel.lists[id] {
			return sel, fmt.Errorf("list %q must be unique, active and enabled", id)
		}
		sel.lists[id] = true
	}
	for i := range p.Rules {
		r := &p.Rules[i]
		if err := sel.addRule(r); err != nil {
			return sel, err
		}
	}
	return sel, nil
}

func (p Profile) validateRoles(opts ProfileOptions) error {
	switch p.Primary {
	case "inherit":
	case "family", "malware", "unfiltered":
		if _, ok := opts.Resolvers[p.Primary]; opts.Enabled && !ok {
			return fmt.Errorf("missing %s resolver", p.Primary)
		}
	default:
		return errors.New("primary must be inherit, family, malware or unfiltered")
	}
	switch p.Ads {
	case "inherit", "off", "local":
	case "upstream", "hybrid":
		if _, ok := opts.Resolvers["ads"]; opts.Enabled && !ok {
			return errors.New("missing ads resolver")
		}
	default:
		return errors.New("ads must be inherit, off, local, upstream or hybrid")
	}
	return nil
}

func (sel *Selection) addRule(r *Rule) error {
	name, err := Canonical(r.Domain)
	if err != nil {
		return err
	}
	if (r.Scope != "exact" && r.Scope != "suffix") || (r.Action != "allow" && r.Action != "deny") || r.Expires < 0 {
		return errors.New("rules need exact or suffix scope, allow or deny action and a nonnegative expires_unix")
	}
	k := key{name, r.Scope == "suffix"}
	if _, ok := sel.rules[k]; ok {
		return fmt.Errorf("duplicate %s rule for %s", r.Scope, name)
	}
	if err := r.SetSchedule(r.Schedule); err != nil {
		return fmt.Errorf("invalid schedule for %s: %w", name, err)
	}
	r.Domain = name
	sel.rules[k] = *r
	return nil
}

// ListIDs reports the effective list selection, including inherited defaults.
func (s *Snapshot) ListIDs(sel Selection) []string {
	return slices.Sorted(maps.Keys(s.lists.selected(sel)))
}
