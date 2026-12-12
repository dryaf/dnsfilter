package policy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/dryaf/dnsfilter/internal/storage"
)

// Source exposes revision metadata without publishing download locations.
type Source struct {
	Name                     string `json:"name"`
	Format                   string `json:"format"`
	Enabled                  bool   `json:"enabled"`
	ProfilesOnly             bool   `json:"profiles_only"`
	Active                   int64  `json:"revision"`
	Previous                 int64  `json:"previous"`
	Entries                  int    `json:"entries"`
	Checksum                 string `json:"sha256"`
	Success                  int64  `json:"last_success"`
	Next                     int64  `json:"next_check"`
	Failures                 int    `json:"failures"`
	LastError                string `json:"last_error,omitempty"`
	Stale                    bool   `json:"stale"`
	id, generation           int64
	location, etag, modified string
}

// Manager serializes changes to persistent policy. DNS readers only load current.
type Manager struct {
	store        *storage.Store
	config       Config
	client       *http.Client
	mu           sync.Mutex
	current      atomic.Pointer[Snapshot]
	listStats    atomic.Pointer[ListMetrics]
	sources      []Source
	settings     Settings
	jobs         singleflight.Group
	requireLists bool
	options      ProfileOptions
}

var generation atomic.Uint64

// New loads committed state without waiting for any network call. Presets
// remain seeded even when an operator subsequently removes the source.
func New(ctx context.Context, store *storage.Store, c Config, requireLists bool) (*Manager, error) {
	return NewWithProfiles(ctx, store, c, requireLists, ProfileOptions{})
}

// NewWithProfiles validates stored profiles against the gateway configuration.
func NewWithProfiles(ctx context.Context, store *storage.Store, c Config, requireLists bool, opts ProfileOptions) (*Manager, error) {
	m := &Manager{options: opts, store: store, config: c, client: newClient(c.Bootstrap), requireLists: requireLists}
	err := m.commit(ctx, 0, all, func(tx *sql.Tx) error {
		for _, preset := range c.SeedPresets {
			res, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO seeded_presets VALUES (?)", preset)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 1 {
				if _, err = tx.ExecContext(ctx, "INSERT INTO blocklists(name,location,format) VALUES (?,?,'wildcard')", preset, presetURL); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

// Snapshot returns the current immutable policy.
func (m *Manager) Snapshot() *Snapshot {
	if m == nil {
		return nil
	}
	return m.current.Load()
}

type rebuild int

const (
	metadata rebuild = iota
	refreshStatus
	rulesOnly
	profilesOnly
	all
)

func (m *Manager) commit(ctx context.Context, expected int64, kind rebuild, apply func(*sql.Tx) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if expected != 0 && expected != m.settings.Revision {
		return ErrConflict
	}
	var settings Settings
	var sources []Source
	var next *Snapshot
	err := m.store.Write(ctx, func(tx *sql.Tx) error {
		if err := apply(tx); err != nil {
			return err
		}
		var err error
		// A check that only changes scheduling or health leaves edits valid.
		query := "SELECT revision,history_rows FROM settings WHERE id=1"
		if m.current.Load() != nil && kind != refreshStatus {
			query = "UPDATE settings SET revision=revision+1 WHERE id=1 RETURNING revision,history_rows"
		}
		if err = tx.QueryRowContext(ctx, query).Scan(&settings.Revision, &settings.HistoryRows); err != nil {
			return err
		}
		sources, err = loadSources(ctx, tx)
		if err != nil {
			return err
		}
		if m.requireLists {
			if err := requireActive(sources); err != nil {
				return err
			}
		}
		if kind == metadata || kind == refreshStatus {
			return nil
		}
		next, err = m.buildSnapshot(ctx, tx, kind, sources)
		return err
	})
	if err != nil {
		return err
	}
	m.settings = settings
	m.sources = sources
	m.sampleLists(sources)
	if next != nil {
		m.current.Store(next)
	}
	return nil
}

func loadSources(ctx context.Context, tx *sql.Tx) ([]Source, error) {
	rows, err := tx.QueryContext(ctx, `SELECT b.id,b.name,b.location,b.format,b.enabled,b.profiles_only,b.generation,
 coalesce(b.active,0),coalesce(b.previous,0),b.last_success,b.next_check,b.failures,b.last_error,
 coalesce(r.entries,0),coalesce(r.checksum,''),coalesce(r.etag,''),coalesce(r.modified,'')
 FROM blocklists b LEFT JOIN revisions r ON r.id=b.active AND r.list_id=b.id ORDER BY b.name`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	sources := []Source{}
	for rows.Next() {
		var s Source
		if err = rows.Scan(&s.id, &s.Name, &s.location, &s.Format, &s.Enabled, &s.ProfilesOnly, &s.generation, &s.Active, &s.Previous, &s.Success, &s.Next, &s.Failures, &s.LastError, &s.Entries, &s.Checksum, &s.etag, &s.modified); err != nil {
			return nil, err
		}
		sources = append(sources, s)
	}
	return sources, rows.Err()
}

func (s *Snapshot) loadLists(ctx context.Context, tx *sql.Tx, sources []Source) error {
	s.lists = listIndex{members: map[key][]string{}, defaults: map[string]bool{}}
	for _, src := range sources {
		if !src.Enabled || src.Active == 0 {
			continue
		}
		if !src.ProfilesOnly {
			s.lists.defaults[src.Name] = true
		}
		rows, err := tx.QueryContext(ctx, `SELECT d.name FROM domain_sources ds JOIN domains d ON d.id=ds.domain WHERE ds.revision=?`, src.Active)
		if err != nil {
			return err
		}
		n := 0
		for rows.Next() {
			var name string
			if err = rows.Scan(&name); err != nil {
				_ = rows.Close()
				return err
			}
			k := key{name, src.Format == "wildcard"}
			s.lists.members[k] = append(s.lists.members[k], src.Name)
			n++
		}
		if err = errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		if n != src.Entries {
			return fmt.Errorf("membership count mismatch for %s", src.Name)
		}
	}
	return nil
}

func (s *Snapshot) loadRules(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `SELECT d.name,r.scope,r.action,r.expires FROM custom_rules r JOIN domains d ON r.domain=d.id WHERE expires=0 OR expires>unixepoch()`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	s.rules = map[key]Rule{}
	for rows.Next() {
		var r Rule
		if err = rows.Scan(&r.Domain, &r.Scope, &r.Action, &r.Expires); err != nil {
			return err
		}
		s.rules[key{r.Domain, r.Scope == "suffix"}] = r
	}
	return rows.Err()
}

// Sources returns current source metadata and freshness.
func (m *Manager) Sources() []Source {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := append([]Source{}, m.sources...)
	for i := range out {
		out[i].Stale = out[i].Success == 0 || time.Since(time.Unix(out[i].Success, 0)) > m.config.UpdateInterval*2
	}
	return out
}

func (m *Manager) source(name string) (Source, error) {
	for _, s := range m.Sources() {
		if s.Name == name {
			return s, nil
		}
	}
	return Source{}, errors.New("source not found")
}

// This check runs under mu after download and before changing any revision.
func (m *Manager) checkCurrent(s Source) error {
	for _, curr := range m.sources {
		if curr.id == s.id && curr.generation == s.generation {
			return nil
		}
	}
	return errors.New("source changed during refresh")
}

func (m *Manager) editRule(ctx context.Context, r Rule, expected int64) error {
	domain, err := Canonical(r.Domain)
	if err != nil {
		return err
	}
	if r.Scope != "exact" && r.Scope != "suffix" {
		return errors.New("expected exact or suffix")
	}
	return m.commit(ctx, expected, rulesOnly, func(tx *sql.Tx) error {
		if r.Action == "revoke" {
			_, err := tx.ExecContext(ctx, "DELETE FROM custom_rules WHERE domain=(SELECT id FROM domains WHERE name=?) AND scope=?", domain, r.Scope)
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO domains(name) VALUES(?)", domain); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO custom_rules(domain,scope,action,expires) VALUES((SELECT id FROM domains WHERE name=?),?,?,?)
  ON CONFLICT(domain,scope) DO UPDATE SET action=excluded.action, expires=excluded.expires
  WHERE action=excluded.action OR (expires>0 AND expires<=unixepoch())`, domain, r.Scope, r.Action, r.Expires)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errors.New("conflicting rule: revoke it first")
		}
		return nil
	})
}

func (m *Manager) add(ctx context.Context, name, format, location string) error {
	if name == "" || len(name) > 64 || name == Preset || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
		return errors.New("use a unique lowercase source ID with letters, digits, - or _")
	}
	if err := m.config.validateSource(location, format); err != nil {
		return err
	}
	return m.commit(ctx, 0, metadata, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO blocklists(name,format,location,enabled) VALUES(?,?,?,0)`, name, format, location)
		return err
	})
}

func (m *Manager) change(ctx context.Context, action, name string, expected int64) error {
	return m.commit(ctx, expected, all, func(tx *sql.Tx) error {
		var query string
		args := []any{name}
		switch action {
		case "remove":
			query = "DELETE FROM blocklists WHERE name=?"
		case "enable", "enable-profiles":
			query = "UPDATE blocklists SET enabled=1,profiles_only=?,generation=generation+1 WHERE name=? AND active IS NOT NULL"
			args = []any{action == "enable-profiles", name}
		case "disable":
			query = "UPDATE blocklists SET enabled=0,generation=generation+1 WHERE name=?"
		case "rollback":
			query = "UPDATE blocklists SET active=previous,previous=active,generation=generation+1,next_check=? WHERE name=? AND previous IS NOT NULL"
			args = []any{time.Now().Add(m.config.UpdateInterval).Unix(), name}
		default:
			return errors.New("unknown source action")
		}
		res, err := tx.ExecContext(ctx, query, args...)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errors.New("source or required revision missing")
		}
		return nil
	})
}

func (m *Manager) cleanup(ctx context.Context) error {
	if err := m.store.PruneHistory(ctx, time.Now()); err != nil {
		return err
	}
	return m.store.Write(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			"DELETE FROM custom_rules WHERE (domain,scope) IN (SELECT domain,scope FROM custom_rules WHERE expires>0 AND expires<=unixepoch() LIMIT 2000)",
			"DELETE FROM profile_rules WHERE (profile,domain,scope) IN (SELECT profile,domain,scope FROM profile_rules WHERE expires>0 AND expires<=unixepoch() LIMIT 2000)",
			"DELETE FROM domains WHERE id IN (SELECT id FROM domains WHERE NOT EXISTS (SELECT 1 FROM profile_rules WHERE domain=domains.id) AND NOT EXISTS (SELECT 1 FROM domain_sources WHERE domain=domains.id) AND NOT EXISTS (SELECT 1 FROM custom_rules WHERE domain=domains.id) LIMIT 10000)",
		} {
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return err
			}
		}
		return nil
	})
}

func (m *Manager) export(ctx context.Context, name string) (any, error) {
	source, err := m.source(name)
	if err != nil {
		return nil, err
	}
	if source.Active == 0 {
		return nil, errors.New("source has no revision")
	}
	names := make([]string, 0, source.Entries)
	err = m.store.Write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, "SELECT d.name FROM domain_sources ds JOIN domains d ON d.id=ds.domain WHERE ds.revision=? ORDER BY d.name", source.Active)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var domain string
			if err := rows.Scan(&domain); err != nil {
				return err
			}
			names = append(names, domain)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	if len(names) != source.Entries {
		return nil, errors.New("revision changed during export")
	}
	return map[string]any{"revision": source.Active, "format": source.Format, "domains": names}, nil
}

// ListMetrics contains only aggregate sizes and update health.
type ListMetrics struct {
	Active  int   `json:"active_lists"`
	Entries int   `json:"active_list_entries"`
	Failed  int   `json:"lists_with_errors"`
	Pending int   `json:"lists_pending"`
	Age     int64 `json:"oldest_update_age_seconds"`
	oldest  int64
}

func (m *Manager) sampleLists(sources []Source) {
	var metrics ListMetrics
	for _, s := range sources {
		if !s.Enabled {
			continue
		}
		if s.Failures > 0 {
			metrics.Failed++
		}
		if s.Active == 0 {
			metrics.Pending++
			continue
		}
		metrics.Active++
		metrics.Entries += s.Entries
		if metrics.oldest == 0 || s.Success < metrics.oldest {
			metrics.oldest = s.Success
		}
	}
	m.listStats.Store(&metrics)
}

// Metrics avoids waiting for an ongoing refresh or an admin transaction.
func (m *Manager) Metrics() ListMetrics {
	stats := *m.listStats.Load()
	if stats.oldest > 0 {
		stats.Age = max(0, time.Now().Unix()-stats.oldest)
	}
	return stats
}

// ErrDefaultLists identifies a missing prerequisite that offline list repair can fix.
var ErrDefaultLists = errors.New("local and hybrid ad filtering require an active default list")

// DefaultListsReady reports whether startup with local ad filtering can proceed.
func DefaultListsReady(sources []Source) bool {
	return requireActive(sources) == nil
}

func requireActive(sources []Source) error {
	ready := false
	for _, s := range sources {
		if !s.Enabled || s.ProfilesOnly {
			continue
		}
		if s.Active == 0 || s.Entries == 0 {
			return fmt.Errorf("%w: refresh %s before enabling it", ErrDefaultLists, s.Name)
		}
		ready = true
	}
	if !ready {
		return fmt.Errorf("%w: enable a default list first or use upstream mode", ErrDefaultLists)
	}
	return nil
}
