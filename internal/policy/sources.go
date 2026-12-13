package policy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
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

func loadSources(ctx context.Context, tx *sql.Tx) ([]Source, error) {
	sources := []Source{}
	err := scanRows(ctx, tx, `SELECT b.id,b.name,b.location,coalesce(b.input_format,b.format),b.enabled,b.profiles_only,b.generation,
 coalesce(b.active,0),coalesce(b.previous,0),b.last_success,b.next_check,b.failures,b.last_error,
 coalesce(r.entries,0),coalesce(r.checksum,''),coalesce(r.etag,''),coalesce(r.modified,'')
 FROM blocklists b LEFT JOIN revisions r ON r.id=b.active AND r.list_id=b.id ORDER BY b.name`, func(rows *sql.Rows) error {
		var s Source
		if err := rows.Scan(&s.id, &s.Name, &s.location, &s.Format, &s.Enabled, &s.ProfilesOnly, &s.generation, &s.Active, &s.Previous, &s.Success, &s.Next, &s.Failures, &s.LastError, &s.Entries, &s.Checksum, &s.etag, &s.modified); err != nil {
			return err
		}
		sources = append(sources, s)
		return nil
	})
	return sources, err
}

func (s *Snapshot) loadLists(ctx context.Context, tx *sql.Tx, sources []Source) error {
	// Reserve for the largest enabled list. Summing counts would overestimate
	// heavily overlapping feeds. Bound the hint even for corrupt metadata.
	var largest int
	for _, src := range sources {
		if src.Enabled && src.Active != 0 {
			largest = max(largest, src.Entries)
		}
	}
	s.lists = listIndex{members: make(map[key]*membership, min(largest, maxEntries)), defaults: map[string]bool{}}
	// Prepend in reverse order to keep the original source order for attribution.
	for i := len(sources) - 1; i >= 0; i-- {
		src := sources[i]
		if !src.Enabled || src.Active == 0 {
			continue
		}
		if !src.ProfilesOnly {
			s.lists.defaults[src.Name] = true
		}
		only := &membership{source: src.Name}
		n := 0
		err := scanRows(ctx, tx, `SELECT d.name FROM domain_sources ds JOIN domains d ON d.id=ds.domain WHERE ds.revision=?`, func(rows *sql.Rows) error {
			var name string
			if err := rows.Scan(&name); err != nil {
				return err
			}
			k := key{name, matchFormat(src.Format) == "wildcard"}
			ids := only
			if existing := s.lists.members[k]; existing != nil {
				ids = &membership{source: src.Name, next: existing}
			}
			s.lists.members[k] = ids
			n++
			return nil
		}, src.Active)
		if err != nil {
			return err
		}
		if n != src.Entries {
			return fmt.Errorf("membership count mismatch for %s", src.Name)
		}
	}
	return nil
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

func (m *Manager) add(ctx context.Context, name, format, location string) error {
	if name == "" || len(name) > 64 || name == Preset || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789-_") != "" {
		return errors.New("use a unique lowercase source ID with letters, digits, - or _")
	}
	if err := m.config.validateSource(location, format); err != nil {
		return err
	}
	return m.commit(ctx, 0, metadata, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO blocklists(name,format,location,enabled,input_format) VALUES(?,?,?,0,nullif(?,?))`, name, matchFormat(format), location, format, matchFormat(format))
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
		return scanRows(ctx, tx, "SELECT d.name FROM domain_sources ds JOIN domains d ON d.id=ds.domain WHERE ds.revision=? ORDER BY d.name", func(rows *sql.Rows) error {
			var domain string
			if err := rows.Scan(&domain); err != nil {
				return err
			}
			names = append(names, domain)
			return nil
		}, source.Active)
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
