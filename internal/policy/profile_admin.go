package policy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// MaxProfileBytes bounds both the submitted and normalized documents.
const MaxProfileBytes = 64 << 10

// Profiles returns a detached copy suitable for editing. Expired rules stay
// inactive even when the periodic database cleanup has not run.
func (s *Snapshot) Profiles() ProfileSet {
	return s.copyProfiles(time.Now().Unix())
}

func (s *Snapshot) copyProfiles(now int64) ProfileSet {
	doc := s.profiles.document
	doc.Profiles = slices.Clone(doc.Profiles)
	doc.Assignments = slices.Clone(doc.Assignments)
	for i := range doc.Profiles {
		p := &doc.Profiles[i]
		p.Lists = slices.Clone(p.Lists)
		p.Rules = slices.DeleteFunc(slices.Clone(p.Rules), func(r Rule) bool { return r.Expires > 0 && r.Expires <= now })
	}
	return doc
}

// YAML returns a canonical editable representation used for approval.
func (doc ProfileSet) YAML() (string, error) {
	b, err := yaml.Marshal(doc)
	if err != nil {
		return "", err
	}
	if len(b) > MaxProfileBytes {
		return "", errors.New("normalized profiles exceed 64 KiB")
	}
	return string(b), nil
}

func decodeProfiles(raw string) (ProfileSet, error) {
	var doc ProfileSet
	if len(raw) > MaxProfileBytes {
		return doc, errors.New("profiles exceed 64 KiB")
	}
	// Inspect tags before typed decoding can discard null sequence entries
	// or truncate a fractional expiry to zero (a permanent rule).
	var tree yaml.Node
	decoder := yaml.NewDecoder(strings.NewReader(raw))
	if err := decoder.Decode(&tree); err != nil {
		return doc, fmt.Errorf("invalid profile YAML: %w", err)
	}
	if err := decoder.Decode(new(yaml.Node)); err != io.EOF {
		return doc, errors.New("expected one profile document")
	}
	if err := validateProfileNode(&tree, ""); err != nil {
		return doc, err
	}
	// Node.Decode cannot enforce KnownFields.
	decoder = yaml.NewDecoder(strings.NewReader(raw))
	decoder.KnownFields(true)
	if err := decoder.Decode(&doc); err != nil {
		return doc, fmt.Errorf("invalid profile YAML: %w", err)
	}
	return doc, nil
}

func validateProfileNode(n *yaml.Node, field string) error {
	if n.Kind == yaml.AliasNode {
		// The anchor's children are validated at its definition.
		return validateProfileScalar(n.Alias, field)
	}
	if n.Kind == yaml.ScalarNode {
		return validateProfileScalar(n, field)
	}
	for i, child := range n.Content {
		key := ""
		if n.Kind == yaml.MappingNode && i%2 == 1 {
			key = n.Content[i-1].Value
		}
		if err := validateProfileNode(child, key); err != nil {
			return err
		}
	}
	return nil
}

func validateProfileScalar(n *yaml.Node, field string) error {
	tag := n.ShortTag()
	switch {
	case tag == "!!null":
		return fmt.Errorf("line %d: null values are not allowed in profiles", n.Line)
	case field == "expires_unix":
		seconds, err := strconv.ParseUint(n.Value, 10, 63)
		if tag != "!!int" || err != nil || n.Value != strconv.FormatUint(seconds, 10) {
			return fmt.Errorf("line %d: expires_unix requires nonnegative decimal integer seconds", n.Line)
		}
	case field == "disabled":
		if tag != "!!bool" {
			return fmt.Errorf("line %d: disabled requires true or false", n.Line)
		}
	case n.Kind == yaml.ScalarNode && tag != "!!str" && tag != "!!merge":
		return fmt.Errorf("line %d: expected a string, quote numeric or boolean IDs", n.Line)
	}
	return nil
}

// ProfilePreview ties an impact summary to exact normalized input and policy revision.
type ProfilePreview struct {
	Revision int64  `json:"revision"`
	Checksum string `json:"sha256"`
	Enabled  bool   `json:"enabled"`
	Added    int    `json:"added"`
	Changed  int    `json:"changed"`
	Removed  int    `json:"removed"`
	Document string `json:"document"`
}

func (v *ProfilePreview) compare(old, next *profileIndex) {
	for prefix, id := range next.prefixes {
		prior, exists := old.prefixes[prefix]
		if !exists {
			v.Added++
		} else if prior != id || old.byID[id].Revision != next.byID[id].Revision {
			v.Changed++
		}
	}
	for prefix := range old.prefixes {
		if _, ok := next.prefixes[prefix]; !ok {
			v.Removed++
		}
	}
}

// PreviewProfiles never publishes or writes to SQLite. Snapshot references
// stay valid while another writer commits. Apply rechecks the edit revision.
func (m *Manager) PreviewProfiles(raw string) (ProfilePreview, error) {
	v, err := m.ReviewProfiles(raw)
	return v.ProfilePreview, err
}

// ProfileReview holds two immutable views of the same gateway revision.
// They share global rules and lists. Only the proposed profile index differs.
type ProfileReview struct {
	ProfilePreview
	Saved, Proposed *Snapshot
	Masked          []string
}

// Draft returns a detached copy, including expired rules so they can be
// corrected explicitly without moving the index of another rule.
func (v ProfileReview) Draft() ProfileSet {
	return v.Proposed.copyProfiles(0)
}

// ReviewProfiles compiles an isolated candidate for side-by-side diagnostics.
func (m *Manager) ReviewProfiles(raw string) (ProfileReview, error) {
	m.mu.Lock()
	saved := m.Snapshot()
	old := saved.profiles
	sources := m.sources
	v := ProfileReview{Saved: saved, ProfilePreview: ProfilePreview{Revision: m.settings.Revision, Enabled: m.options.Enabled}}
	m.mu.Unlock()
	doc, err := decodeProfiles(raw)
	if err != nil {
		return v, err
	}
	// Staging with routing turned off still requires valid resolver references.
	opts := m.options
	opts.Enabled = true
	original := slices.Clone(doc.Assignments)
	next, err := compileProfiles(doc, opts, sources, old)
	if err != nil {
		return v, err
	}
	for i, a := range original {
		if a.CIDR != doc.Assignments[i].CIDR {
			v.Masked = append(v.Masked, a.CIDR+" → "+doc.Assignments[i].CIDR)
		}
	}
	v.Document, err = doc.YAML()
	if err != nil {
		return v, err
	}
	// The SQLite revision does not change on a YAML-only restart. Include
	// the actual routing switch (not the forced-on validation options).
	approval, err := json.Marshal(struct {
		Revision int64
		Document string
		Gateway  ProfileOptions
		Mode     string
		BlockTTL time.Duration
	}{v.Revision, v.Document, m.options, m.config.Mode, m.config.BlockTTL})
	if err != nil {
		return v, err
	}
	v.Checksum = fmt.Sprintf("%x", sha256.Sum256(approval))
	v.compare(old, next)
	next.enabled = v.Enabled
	proposed := *saved
	proposed.profiles = next
	v.Proposed = &proposed
	return v, nil
}

// ErrExpiredProfileRule prevents applying a draft whose temporary protection lapsed.
var ErrExpiredProfileRule = errors.New("profile rule expired")

// CheckExpiry rejects stale absolute deadlines without extending a rule.
func (v ProfileReview) CheckExpiry(now time.Time) error {
	for _, p := range v.Proposed.profiles.document.Profiles {
		for _, rule := range p.Rules {
			if rule.Expires != 0 && rule.Expires <= now.Unix() {
				return fmt.Errorf("%w in %s for %s", ErrExpiredProfileRule, p.ID, rule.Domain)
			}
		}
	}
	return nil
}

// ApplyProfiles commits all profiles, assignments and rules together.
func (m *Manager) ApplyProfiles(ctx context.Context, raw string, expected int64, checksum string) error {
	if expected <= 0 || expected != m.Settings().Revision {
		return ErrConflict
	}
	v, err := m.ReviewProfiles(raw)
	if err != nil {
		return err
	}
	if v.Checksum != checksum || expected != v.Revision {
		return ErrConflict
	}
	return m.commit(ctx, expected, profilesOnly, func(tx *sql.Tx) error {
		if err := v.CheckExpiry(time.Now()); err != nil {
			return err
		}
		return replaceProfiles(ctx, tx, v.Proposed.profiles.document)
	})
}

func (m *Manager) profileCommand(ctx context.Context, args []string) (any, error) {
	switch args[0] {
	case "profiles":
		return m.Snapshot().Profiles(), nil
	case "profile-preview":
		return m.PreviewProfiles(args[1])
	default:
		rev, err := strconv.ParseInt(args[2], 10, 64)
		if err != nil {
			return nil, errors.New("expected revision from profile-preview")
		}
		return "updated", m.ApplyProfiles(ctx, args[1], rev, args[3])
	}
}
