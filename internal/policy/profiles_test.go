package policy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const exampleProfiles = `profiles:
  - id: family
    primary: family
    ads: upstream
    rules:
      - {domain: Ads.TEST., action: deny, scope: suffix}
  - id: work
    primary: malware
    ads: off
  - id: paused
    disabled: true
assignments:
  - {cidr: 10.1.2.3/8, profile: family}
  - {cidr: 10.1.2.0/24, profile: work}
  - {cidr: 10.1.2.3/32, profile: default}
  - {cidr: 10.1.2.4/32, profile: paused}
  - {cidr: 'fd99::/48', profile: family}
  - {cidr: 'fd99::3/128', profile: work}
`
const emptyProfiles = "profiles: []\nassignments: []\n"

func profileManager(t *testing.T) *Manager {
	t.Helper()
	base := testManager(t)
	opts := ProfileOptions{Enabled: true, Resolvers: map[string]ResolverEndpoint{"family": {}, "malware": {}, "ads": {}}}
	m, err := NewWithProfiles(t.Context(), base.store, base.config, false, opts)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func publishProfiles(t *testing.T, m *Manager, doc string) ProfilePreview {
	t.Helper()
	v, err := m.PreviewProfiles(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.ApplyProfiles(t.Context(), v.Document, v.Revision, v.Checksum); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestProfileSelection(t *testing.T) {
	m := profileManager(t)
	v := publishProfiles(t, m, exampleProfiles)
	if v.Added != 6 || v.Changed+v.Removed != 0 || !strings.Contains(v.Document, "10.0.0.0/8") {
		t.Fatal(v)
	}
	s := m.Snapshot()
	for raw, want := range map[string]string{
		"10.8.8.8": "family", "10.1.2.1": "work", "::ffff:10.1.2.1": "work", "10.1.2.3": "default", "10.1.2.4": "default",
		"fd99::1": "family", "fd99::3": "work", "fd98::3": "default", "192.0.2.2": "default",
	} {
		if got := s.Select(netip.MustParseAddr(raw)); got.ID != want {
			t.Errorf("%s got %s want %s", raw, got.ID, want)
		}
	}
	doc := s.Profiles()
	doc.Assignments[0].Profile = "edited"
	doc.Profiles[0].Rules[0].Domain = "edited.test"
	b, err := json.Marshal(s.Profiles())
	if err != nil || strings.Contains(string(b), "edited") {
		t.Fatal("shared state escaped")
	}
	// The CLI's JSON export is also valid input to the YAML editor.
	v = publishProfiles(t, m, string(b))
	if v.Changed+v.Added+v.Removed != 0 {
		t.Fatal(v)
	}
	v = publishProfiles(t, m, strings.Replace(exampleProfiles, "action: deny", "action: allow", 1))
	if v.Changed != 2 || v.Added+v.Removed != 0 {
		t.Fatal(v)
	}
	v = publishProfiles(t, m, emptyProfiles)
	if v.Removed != 6 || m.Snapshot().Select(netip.MustParseAddr("10.2.3.4")).ID != "default" {
		t.Fatal(v)
	}
}

func TestProfileValidation(t *testing.T) {
	m := profileManager(t)
	for _, raw := range []string{
		"", "profiles: []", "assignments: []", emptyProfiles + "---\n" + emptyProfiles,
		strings.Repeat("x", MaxProfileBytes+1), emptyProfiles + "unknown: true",
		strings.Replace(exampleProfiles, "10.1.2.0/24", "10.0.0.0/8", 1),
		strings.Replace(exampleProfiles, "10.1.2.0/24", "::ffff:10.1.2.0/120", 1),
		strings.Replace(exampleProfiles, "10.1.2.0/24", "10.1.2.0", 1),
		strings.Replace(exampleProfiles, "profile: work", "profile: unknown", 1),
		strings.Replace(exampleProfiles, "id: work", "id: family", 1),
		strings.Replace(exampleProfiles, "id: work", "id: default", 1),
		strings.Replace(exampleProfiles, "primary: family", "primary: unfiltered", 1),
		strings.Replace(exampleProfiles, "primary: family", "primary: arbitrary", 1),
		strings.Replace(exampleProfiles, "ads: upstream", "ads: hybrid", 1),
		strings.Replace(exampleProfiles, "ads: off", "ads: local\n    lists: [missing]", 1),
		strings.Replace(exampleProfiles, "ads: off", "ads: never", 1),
		strings.Replace(exampleProfiles, "scope: suffix", "scope: all", 1),
		strings.Replace(exampleProfiles, "action: deny", "action: skip", 1),
		strings.Replace(exampleProfiles, "Ads.TEST.", "invalid", 1),
		strings.Replace(exampleProfiles, "scope: suffix}", "scope: suffix}\n      - {domain: ads.test, action: allow, scope: suffix}", 1),
	} {
		if _, err := m.PreviewProfiles(raw); err == nil {
			t.Errorf("accepted %.200s", raw)
		}
	}
}

func TestProfileApprovalAndRollback(t *testing.T) {
	m := profileManager(t)
	v, err := m.PreviewProfiles(exampleProfiles)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.ApplyProfiles(t.Context(), emptyProfiles, v.Revision, v.Checksum); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	execute(t, m, "deny global.test exact")
	if err = m.ApplyProfiles(t.Context(), v.Document, v.Revision, v.Checksum); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	publishProfiles(t, m, exampleProfiles)
	before := m.Snapshot()
	settings := m.Settings()
	err = m.store.Write(t.Context(), func(tx *sql.Tx) error {
		_, e := tx.Exec("CREATE TRIGGER reject_prefix BEFORE INSERT ON profile_assignments BEGIN SELECT RAISE(ABORT,'rollback test'); END")
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	v, err = m.PreviewProfiles(strings.Replace(exampleProfiles, "10.1.2.3/32", "10.2.3.4/32", 1))
	if err != nil {
		t.Fatal(err)
	}
	if err = m.ApplyProfiles(t.Context(), v.Document, v.Revision, v.Checksum); err == nil {
		t.Fatal("injected failure ignored")
	}
	if m.Snapshot() != before || m.Settings() != settings {
		t.Fatal("failed commit published")
	}
	verifyRestart(t, m)
}

func verifyRestart(t *testing.T, m *Manager) {
	t.Helper()
	ctx := t.Context()
	ip := netip.MustParseAddr("10.1.2.3")
	restored, err := NewWithProfiles(ctx, m.store, m.config, false, m.options)
	if err != nil || restored.Snapshot().Select(ip).ID != "default" || restored.Settings() != m.Settings() {
		t.Fatal("rollback lost previous data", err)
	}
	if _, err = NewWithProfiles(ctx, m.store, m.config, false, ProfileOptions{Enabled: true}); err == nil {
		t.Fatal("missing dependencies accepted")
	}
	stopped, err := New(ctx, m.store, m.config, false)
	if err != nil || stopped.Snapshot().Select(netip.MustParseAddr("10.9.9.9")).ID != "default" || len(stopped.Snapshot().Profiles().Assignments) != 6 {
		t.Fatal("global disable lost profiles", err)
	}
}

func TestProfileListReferencesAndExpiry(t *testing.T) {
	m := profileManager(t)
	writeList(t, m, "in-list.test\n")
	execute(t, m, "add feed domains file:feed")
	execute(t, m, "refresh feed")
	expires := time.Now().Add(time.Hour).Unix()
	raw := fmt.Sprintf(`profiles:
- id: school
  ads: local
  lists: [feed]
  rules:
    - {domain: exception.test, scope: exact, action: allow, expires_unix: %d}
assignments: [{cidr: 10.0.0.0/8, profile: school}]
`, expires)
	if _, err := m.PreviewProfiles(raw); err == nil {
		t.Fatal("disabled source accepted")
	}
	execute(t, m, "enable feed")
	publishProfiles(t, m, raw)
	for _, verb := range []string{"disable", "remove"} {
		if _, err := m.Execute(t.Context(), []string{verb, "feed"}); err == nil {
			t.Fatal("orphaned list selection")
		}
	}
	if err := m.cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewWithProfiles(t.Context(), m.store, m.config, false, m.options)
	if err != nil {
		t.Fatal(err)
	}
	s := restarted.Snapshot()
	sel := s.Select(netip.MustParseAddr("10.99.0.1"))
	if s.MatchProfile("in-list.test", true, 0, sel).Action != "deny" || s.MatchProfile("exception.test", true, expires-1, sel).Action != "allow" || s.MatchProfile("exception.test", true, expires, sel).Action != "" {
		t.Fatal("list, cleanup or expiry failure")
	}
}

func TestProfileCommands(t *testing.T) {
	m := profileManager(t)
	v, err := m.Execute(t.Context(), []string{"profile-preview", exampleProfiles})
	if err != nil {
		t.Fatal(err)
	}
	review := v.(ProfilePreview)
	args := []string{"profile-apply", exampleProfiles, fmt.Sprint(review.Revision), review.Checksum}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = m.Execute(ctx, args); err == nil {
		t.Fatal("canceled edit accepted")
	}
	if _, err = m.Execute(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	if len(execute(t, m, "profiles").(ProfileSet).Profiles) != 3 {
		t.Fatal("export failed")
	}
}

func TestProfileStrictTypes(t *testing.T) {
	m := profileManager(t)
	publishProfiles(t, m, exampleProfiles)
	before := m.Snapshot()
	revision := m.Settings().Revision
	reject := func(raw string) {
		t.Helper()
		if _, err := m.PreviewProfiles(raw); err == nil {
			t.Errorf("preview accepted %s", raw)
		}
		if err := m.ApplyProfiles(t.Context(), raw, revision, ""); err == nil || errors.Is(err, ErrConflict) {
			t.Errorf("apply failed to validate input: %v", err)
		}
	}
	for _, val := range []string{"0.5", "-0.8", "1.9", "1e-5", "1.0", "null", "~", "", "-1", "012", "0x10", "9223372036854775808", "'0'"} {
		reject(strings.Replace(exampleProfiles, "action: deny", "action: allow, expires_unix: "+val, 1))
	}
	for _, raw := range []string{
		"profiles: [null]\nassignments: [null]",
		"profiles: []\nassignments:\n  -",
		"profiles: [{id: work, rules: [null]}]\nassignments: []",
		"profiles: [{id: work, lists: [null]}]\nassignments: []",
		"profiles: [{id: work, disabled: null}]\nassignments: []",
		"profiles: [{id: work, disabled: yes}]\nassignments: []",
		"profiles: [{id: work, primary: null}]\nassignments: []",
		"profiles: [{id: work, ads: null}]\nassignments: []",
		"profiles: [{id: work, rules: [{domain: x.test, scope: exact, action: allow, expires_unix: 0.1}]}]\nassignments: []",
	} {
		reject(raw)
	}
	if before != m.Snapshot() || m.Settings().Revision != revision {
		t.Fatal("invalid input changed the running policy")
	}
	for _, val := range []string{"0", "4102444800"} {
		publishProfiles(t, m, strings.Replace(exampleProfiles, "action: deny", "action: allow, expires_unix: "+val, 1))
	}
}

func TestProfileApprovalAcrossRestart(t *testing.T) {
	m := profileManager(t)
	opts := m.options
	opts.Enabled = false
	staged, err := NewWithProfiles(t.Context(), m.store, m.config, false, opts)
	if err != nil {
		t.Fatal(err)
	}
	v, err := staged.PreviewProfiles(exampleProfiles)
	if err != nil || v.Enabled {
		t.Fatal(err)
	}
	live, err := NewWithProfiles(t.Context(), m.store, m.config, false, m.options)
	if err != nil || live.Settings().Revision != v.Revision {
		t.Fatal(err)
	}
	if err = live.ApplyProfiles(t.Context(), v.Document, v.Revision, v.Checksum); !errors.Is(err, ErrConflict) {
		t.Fatal("accepted a staged approval after routing was enabled", err)
	}
	if len(live.Snapshot().Profiles().Assignments) != 0 || live.Settings().Revision != v.Revision {
		t.Fatal("stale approval published")
	}
	publishProfiles(t, live, exampleProfiles)
}

func TestProfileOnlyFeedLifecycle(t *testing.T) {
	m := profileManager(t)
	writeList(t, m, "extra.test\n")
	execute(t, m, "add extra domains file:feed")
	if _, err := m.Execute(t.Context(), []string{"enable-profiles", "extra"}); err == nil {
		t.Fatal("enabled a feed without a revision")
	}
	execute(t, m, "refresh extra")
	execute(t, m, "enable-profiles extra")
	if _, err := New(t.Context(), m.store, m.config, true); err == nil {
		t.Fatal("profile-only feed satisfied default local-mode prerequisite")
	}
	publishProfiles(t, m, strings.Replace(exampleProfiles, "ads: upstream", "ads: local\n    lists: [extra]", 1))
	execute(t, m, "deny global.test exact")
	restarted, err := NewWithProfiles(t.Context(), m.store, m.config, false, m.options)
	if err != nil {
		t.Fatal(err)
	}
	m = restarted
	check := func(name string) {
		t.Helper()
		s := m.Snapshot()
		sel := s.Select(netip.MustParseAddr("10.2.3.4"))
		if s.Match(name, true, 0).Action != "" || s.MatchProfile(name, true, 0, sel).Action != "deny" {
			t.Fatal("feed scope lost", name)
		}
	}
	if src := m.Sources()[0]; !src.Enabled || !src.ProfilesOnly || m.Metrics().Active != 1 {
		t.Fatal("profile feed inactive after restart", src)
	}
	check("extra.test")
	writeList(t, m, "updated.test\n")
	execute(t, m, "refresh extra")
	check("updated.test")
	execute(t, m, "rollback extra")
	check("extra.test")
	execute(t, m, "enable extra")
	if m.Snapshot().Match("extra.test", true, 0).Action != "deny" {
		t.Fatal("feed missing from default policy")
	}
	required, err := NewWithProfiles(t.Context(), m.store, m.config, true, m.options)
	if err != nil {
		t.Fatal(err)
	}
	if err = required.Edit(t.Context(), required.Settings().Revision, []string{"enable-profiles", "extra"}); err == nil {
		t.Fatal("moved the last required default feed")
	}
	if required.Sources()[0].ProfilesOnly {
		t.Fatal("failed scope change published")
	}
}

func TestIsolatedProfileReview(t *testing.T) {
	m := profileManager(t)
	publishProfiles(t, m, exampleProfiles)
	current := m.Snapshot()
	revision := m.Settings().Revision
	candidate := strings.Replace(exampleProfiles, "profile: default", "profile: family", 1)
	review, err := m.ReviewProfiles(candidate)
	if err != nil {
		t.Fatal(err)
	}
	address := netip.MustParseAddr("10.1.2.3")
	if review.Saved != current || review.Proposed == current || review.Saved.Select(address).ID != "default" || review.Proposed.Select(address).ID != "family" {
		t.Fatal("expected a detached comparison")
	}
	draft := review.Draft()
	draft.Profiles[0].Rules[0].Action = "allow"
	draft.Assignments[0].CIDR = ""
	if review.Draft().Profiles[0].Rules[0].Action != "deny" || review.Draft().Assignments[0].CIDR != "10.0.0.0/8" {
		t.Fatal("edit mutated frozen candidate")
	}
	if len(review.Masked) != 1 || review.Saved.Generation != review.Proposed.Generation || revision != m.Settings().Revision || current != m.Snapshot() {
		t.Fatal("review must not publish")
	}
	cli, err := m.PreviewProfiles(review.Document)
	if err != nil || cli.Checksum != review.Checksum {
		t.Fatal("CLI and web previews disagree", err)
	}
}

func TestProfileReviewExpiryAtCommit(t *testing.T) {
	m := profileManager(t)
	stale := strings.Replace(exampleProfiles, "action: deny", "action: deny, expires_unix: 1", 1)
	v, err := m.ReviewProfiles(stale)
	if err != nil {
		t.Fatal(err)
	}
	if err = m.ApplyProfiles(t.Context(), v.Document, v.Revision, v.Checksum); !errors.Is(err, ErrExpiredProfileRule) {
		t.Fatal("expired change was not rejected", err)
	}
	if m.Settings().Revision != v.Revision || m.Snapshot() != v.Saved {
		t.Fatal("expired change advanced revision")
	}
}
