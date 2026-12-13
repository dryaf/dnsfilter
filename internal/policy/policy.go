// Package policy manages immutable DNS policy snapshots and their SQLite revisions.
package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// Preset identifies the built-in wildcard feed.
const Preset = "hagezi-normal"
const presetURL = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/multi-onlydomains.txt"

// Config contains operator-controlled limits and initial list selections.
type Config struct {
	Mode           string        `yaml:"mode"`
	UpdateInterval time.Duration `yaml:"update_interval"`
	RetryInterval  time.Duration `yaml:"retry_interval"`
	BlockTTL       time.Duration `yaml:"block_ttl"`
	SeedPresets    []string      `yaml:"seed_presets"`
	ImportDir      string        `yaml:"import_dir"`
	Bootstrap      string        `yaml:"bootstrap_dns"`
}

// Defaults leaves list downloads and local enforcement off.
func Defaults() Config {
	return Config{Mode: "upstream", UpdateInterval: 24 * time.Hour, RetryInterval: 30 * time.Minute, BlockTTL: time.Minute, Bootstrap: "1.1.1.1:53"}
}

// WithDefaults also supports programmatically constructed, zero-value configurations.
func (c Config) WithDefaults() Config {
	if c.Mode == "" && c.UpdateInterval == 0 && c.RetryInterval == 0 && c.BlockTTL == 0 && c.Bootstrap == "" && c.ImportDir == "" && c.SeedPresets == nil {
		return Defaults()
	}
	return c
}

// Validate checks settings without touching state or contacting a resolver.
func (c Config) Validate(db bool) error {
	switch c.Mode {
	case "upstream":
	case "local", "hybrid":
		if !db {
			return errors.New("local and hybrid modes require database.enabled")
		}
	default:
		return errors.New("blocklists.mode must be upstream, hybrid or local")
	}
	if c.ImportDir != "" && !db {
		return errors.New("import_dir requires database.enabled")
	}
	if len(c.SeedPresets) > 0 && (!db || len(c.SeedPresets) != 1 || c.SeedPresets[0] != Preset) {
		return fmt.Errorf("seed_presets requires database.enabled and supports only %s", Preset)
	}
	return c.validateLimits()
}

func (c Config) validateLimits() error {
	if c.UpdateInterval < time.Minute || c.UpdateInterval > 30*24*time.Hour || c.RetryInterval < time.Minute || c.RetryInterval > c.UpdateInterval {
		return errors.New("require 1m <= retry_interval <= update_interval <= 720h")
	}
	if c.BlockTTL < time.Second || c.BlockTTL > time.Hour || c.BlockTTL%time.Second != 0 {
		return errors.New("block_ttl must be whole seconds from 1s to 1h")
	}
	if ap, err := netip.ParseAddrPort(c.Bootstrap); err != nil || ap.Port() == 0 || ap.Addr().IsUnspecified() {
		return errors.New("bootstrap_dns requires a literal IP and port")
	}
	return c.validateDirectory()
}

func (c Config) validateDirectory() error {
	if c.ImportDir != "" && (!filepath.IsAbs(c.ImportDir) || filepath.Clean(c.ImportDir) != c.ImportDir || c.ImportDir == "/") {
		return errors.New("import_dir requires storage and an absolute dedicated directory")
	}
	return nil
}

// Canonical converts a host rule to its ASCII DNS lookup form.
func Canonical(raw string) (string, error) {
	name, err := idna.Lookup.ToASCII(strings.TrimSuffix(raw, "."))
	name = strings.ToLower(name)
	if err != nil || len(name) > 253 || !strings.Contains(name, ".") || strings.Contains(name, "..") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return "", errors.New("expected a valid domain with at least two labels")
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", errors.New("IP addresses are not domain rules")
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) > 63 {
			return "", errors.New("DNS label too long")
		}
	}
	return name, nil
}

type key struct {
	Name   string
	Suffix bool
}

// Rule identifies a custom exception or block.
type Rule struct {
	Domain   string `json:"domain" yaml:"domain"`
	Scope    string `json:"scope" yaml:"scope"`
	Action   string `json:"action" yaml:"action"`
	Expires  int64  `json:"expires_unix,omitempty" yaml:"expires_unix,omitempty"`
	Schedule string `json:"schedule,omitempty" yaml:"schedule,omitempty"`
	window   weeklyWindow
}

// Decision is valid until Expires, or indefinitely when it is zero.
type Decision struct {
	Winner      Rule     `json:"-"`
	ProfileRule bool     `json:"profile_rule,omitempty"`
	Custom      bool     `json:"custom,omitempty"`
	Action      string   `json:"action"`
	Expires     int64    `json:"expires_unix,omitempty"`
	Sources     []string `json:"sources,omitempty"`
}

// Snapshot is immutable once published. Reads require no lock or storage access.
type Snapshot struct {
	Generation uint64
	profiles   *profileIndex
	rules      map[key]Rule
	lists      listIndex
}

// Keep membership and default scope together across partial snapshot rebuilds.
type listIndex struct {
	members  map[key]*membership
	defaults map[string]bool
}

// A source shares one tail node across all its single-source names.
// Only overlapping memberships need an additional node per name.
type membership struct {
	source string
	next   *membership
}

func (idx listIndex) selected(sel Selection) map[string]bool {
	if sel.lists != nil {
		return sel.lists
	}
	return idx.defaults
}

// Match applies exact rules, then the most specific applicable suffix rule,
// then all contributing lists. DNS queries may also contain service labels.
func (s *Snapshot) Match(name string, public bool, now int64) Decision {
	return s.MatchProfile(name, public, now, Selection{})
}

// MatchProfile evaluates global custom rules before any profile rule, even
// when a profile rule has a more specific domain. Only selected lists count.
func (s *Snapshot) MatchProfile(name string, public bool, now int64, sel Selection) Decision {
	if s == nil {
		return Decision{}
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if strings.ContainsAny(name, "\\") {
		return Decision{}
	}
	if strings.IndexFunc(name, func(r rune) bool { return r > 127 }) >= 0 {
		var err error
		if name, err = Canonical(name); err != nil {
			return Decision{}
		}
	}
	var result Decision
	var global, local ruleMatch
	selected := s.lists.selected(sel)
	for k := (key{name, false}); k.Name != ""; {
		global.consider(s.rules, k, now)
		if global.winner.Action == "" {
			local.consider(sel.rules, k, now)
		}
		if public {
			result.addSources(s.lists.members[k], selected)
		}
		if !k.Suffix {
			k.Suffix = true
		} else {
			_, k.Name, _ = strings.Cut(k.Name, ".")
		}
	}
	result.Winner, result.Expires = global.winner, global.until
	if result.Winner.Action == "" {
		result.Winner = local.winner
		result.ProfileRule = local.winner.Action != ""
		result.Expires = earlier(result.Expires, local.until)
	}
	if result.Winner.Action != "" {
		result.Custom = true
		result.Action = result.Winner.Action
	} else if len(result.Sources) > 0 {
		result.Action = "deny"
	}
	return result
}

func unexpiredRule(rules map[key]Rule, k key, now int64) Rule {
	r := rules[k]
	if r.Expires != 0 && r.Expires <= now {
		return Rule{}
	}
	return r
}

func (d *Decision) addSources(ids *membership, selected map[string]bool) {
	for node := ids; node != nil; node = node.next {
		id := node.source
		if selected[id] && !slices.Contains(d.Sources, id) {
			d.Sources = append(d.Sources, id)
		}
	}
}
