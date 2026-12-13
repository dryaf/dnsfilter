package policy

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/dryaf/dnsfilter/internal/storage"
)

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

func scanRows(ctx context.Context, tx *sql.Tx, query string, scan func(*sql.Rows) error, args ...any) (err error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}
