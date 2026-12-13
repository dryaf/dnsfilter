package lib

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/dryaf/dnsfilter/internal/policy"
)

type networkRow struct {
	policy.Assignment
	Parent, Fallback, Warning string
	Disabled, Shadowed        bool
}

// Merge two complete siblings into their parent. This detects a network
// covered by several narrower assignments without enumerating any hosts.
type prefixCover map[netip.Prefix]bool

func halves(p netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := p.Bits()
	data := p.Addr().AsSlice()
	data[bits/8] |= 1 << (7 - bits%8)
	right, _ := netip.AddrFromSlice(data)
	return netip.PrefixFrom(p.Addr(), bits+1), netip.PrefixFrom(right, bits+1)
}

func (c prefixCover) add(p netip.Prefix) {
	for {
		c[p] = true
		if p.Bits() == 0 {
			return
		}
		p = netip.PrefixFrom(p.Addr(), p.Bits()-1).Masked()
		left, right := halves(p)
		if !c[left] || !c[right] {
			return
		}
	}
}

func (c prefixCover) coverage(p netip.Prefix) string {
	for bits := p.Bits(); bits >= 0; bits-- {
		if c[netip.PrefixFrom(p.Addr(), bits).Masked()] {
			return ""
		}
	}
	for a := range c {
		if a.Overlaps(p) {
			return "Partly outside DNS access"
		}
	}
	return "Outside DNS access"
}

func networkRows(doc policy.ProfileSet, allowed []netip.Prefix) []networkRow {
	access := prefixCover{}
	access.add(netip.MustParsePrefix("127.0.0.0/8"))
	access.add(netip.MustParsePrefix("::1/128"))
	for _, a := range allowed {
		access.add(a)
	}
	disabled := map[string]bool{}
	for _, p := range doc.Profiles {
		disabled[p.ID] = p.Disabled
	}
	nets := prefixCover{}
	names := map[netip.Prefix]string{}
	for _, a := range doc.Assignments {
		p := netip.MustParsePrefix(a.CIDR)
		nets.add(p)
		names[p] = a.Profile
	}
	prefixes := slices.SortedFunc(maps.Keys(names), func(a, b netip.Prefix) int {
		if n := a.Addr().Compare(b.Addr()); n != 0 {
			return n
		}
		return a.Bits() - b.Bits()
	})
	rows := make([]networkRow, 0, len(prefixes))
	for _, p := range prefixes {
		a := policy.Assignment{CIDR: p.String(), Profile: names[p]}
		r := networkRow{Assignment: a, Disabled: disabled[a.Profile], Warning: access.coverage(p), Fallback: "default"}
		if !p.IsSingleIP() {
			left, right := halves(p)
			r.Shadowed = nets[left] && nets[right]
		}
		for bits := p.Bits() - 1; bits >= 0; bits-- {
			parent := netip.PrefixFrom(p.Addr(), bits).Masked()
			if id := names[parent]; id != "" {
				r.Parent = parent.String()
				if !disabled[id] {
					r.Fallback = id
				}
				break
			}
		}
		rows = append(rows, r)
	}
	return rows
}

type profileChange struct{ Label, Before, After string }

func profileValues(doc policy.ProfileSet) map[string]string {
	values := map[string]string{}
	for _, p := range doc.Profiles {
		state := "Enabled"
		if p.Disabled {
			state = "Disabled"
		}
		desc := fmt.Sprintf("%s · primary %s · ads %s", state, p.Primary, p.Ads)
		if len(p.Lists) > 0 {
			desc += " · " + strings.Join(p.Lists, ", ")
		}
		values["Profile "+p.ID] = desc
		for _, r := range p.Rules {
			expires := "Permanent"
			if r.Expires > 0 {
				expires = "Until " + time.Unix(r.Expires, 0).UTC().Format("02 Jan 2006 15:04:05 UTC")
			}
			if r.Schedule != "" {
				expires += " · " + r.Schedule + " UTC"
			}
			action := "Block"
			if r.Action == "allow" {
				action = "Allow"
			}
			values[p.ID+" · "+r.Domain+" · "+r.Scope] = action + " · " + expires
		}
	}
	for _, a := range doc.Assignments {
		values[a.CIDR] = a.Profile
	}
	return values
}

// Describe the broader policy exposed by deleting an exception. Sampling
// the network's first address could accidentally pick a narrower child.
func broaderPolicies(doc policy.ProfileSet) map[netip.Prefix]string {
	disabled := map[string]bool{}
	for _, p := range doc.Profiles {
		disabled[p.ID] = p.Disabled
	}
	result := make(map[netip.Prefix]string, len(doc.Assignments))
	for _, a := range doc.Assignments {
		id := a.Profile
		if disabled[id] {
			id = "default"
		}
		result[netip.MustParsePrefix(a.CIDR)] = id
	}
	return result
}

func fallback(names map[netip.Prefix]string, cidr string) string {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return "None"
	}
	id := "default"
	for bits := p.Bits() - 1; bits >= 0; bits-- {
		if parent := names[netip.PrefixFrom(p.Addr(), bits).Masked()]; parent != "" {
			id = parent
			break
		}
	}
	result := "Unassigned · falls back to " + id
	if !p.IsSingleIP() {
		result += " except for narrower assignments"
	}
	return result
}

func changes(old, next policy.ProfileSet) []profileChange {
	before, after := profileValues(old), profileValues(next)
	saved, proposed := broaderPolicies(old), broaderPolicies(next)
	keys := maps.Clone(before)
	maps.Copy(keys, after)
	var result []profileChange
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		a, b := before[k], after[k]
		if a == b {
			continue
		}
		if a == "" {
			a = fallback(saved, k)
		}
		if b == "" {
			b = fallback(proposed, k)
		}
		result = append(result, profileChange{k, a, b})
	}
	return result
}
