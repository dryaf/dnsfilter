package policy

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"
)

// ErrConflict means another writer published since the form was rendered.
var ErrConflict = errors.New("policy changed, reload before submitting")

// Settings is published under the same lock as source metadata.
type Settings struct {
	Revision    int64
	HistoryRows int
}

// Settings returns the current edit token and validated display preferences.
func (m *Manager) Settings() Settings {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.settings
}

// Edit permits only web-managed actions. Zero is reserved for local commands.
func (m *Manager) Edit(ctx context.Context, expected int64, args []string) error {
	if expected <= 0 || expected != m.Settings().Revision {
		return ErrConflict
	}
	if len(args) < 2 {
		return errors.New("missing parameters")
	}
	switch args[0] {
	case "enable", "enable-profiles", "disable", "rollback":
		return m.change(ctx, args[0], args[1], expected)
	case "history":
		rows, err := strconv.Atoi(args[1])
		if err == nil && (rows == 10 || rows == 25 || rows == 50) {
			return m.commit(ctx, expected, metadata, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, "UPDATE settings SET history_rows=? WHERE id=1", rows)
				return err
			})
		}
	}
	return errors.New("invalid edit")
}

// ChangeRule returns the inverse of a successful edit for this session.
// The revision check inside editRule also covers the snapshot read here.
func (m *Manager) ChangeRule(ctx context.Context, expected int64, change Rule) (Rule, error) {
	if expected <= 0 || expected != m.Settings().Revision {
		return Rule{}, ErrConflict
	}
	if change.Action != "allow" && change.Action != "deny" && change.Action != "revoke" {
		return Rule{}, errors.New("invalid rule action")
	}
	name, err := Canonical(change.Domain)
	if err != nil {
		return Rule{}, err
	}
	// Undo must also restore a scheduled rule outside its current window.
	prior := unexpiredRule(m.Snapshot().rules, key{name, change.Scope == "suffix"}, time.Now().Unix())
	if prior.Action == "" {
		prior = Rule{Domain: name, Scope: change.Scope, Action: "revoke"}
	}
	return prior, m.editRule(ctx, change, expected)
}

// Preview describes the exact candidate that can be approved for publication.
type Preview struct {
	Name, Checksum                string
	Before, After, Added, Removed int
}

// Preview fetches and compares a source without staging changes in SQLite.
func (m *Manager) Preview(ctx context.Context, expected int64, name string) (Preview, error) {
	if expected <= 0 || m.Settings().Revision != expected {
		return Preview{}, ErrConflict
	}
	s, err := m.source(name)
	if err != nil {
		return Preview{}, err
	}
	data, err := m.fetch(ctx, s)
	if err != nil {
		return Preview{}, err
	}
	result := Preview{Name: name, Checksum: s.Checksum, Before: s.Entries, After: s.Entries}
	if !data.unchanged {
		result.Checksum = data.checksum
		result.After = len(data.names)
		names := make(map[string]bool, len(data.names))
		for _, domain := range data.names {
			names[domain] = true
		}
		if s.Active != 0 {
			err = m.store.Write(ctx, func(tx *sql.Tx) error {
				rows, err := tx.QueryContext(ctx, "SELECT d.name FROM domain_sources ds JOIN domains d ON d.id=ds.domain WHERE ds.revision=?", s.Active)
				if err != nil {
					return err
				}
				defer func() { _ = rows.Close() }()
				for rows.Next() {
					var domain string
					if err = rows.Scan(&domain); err != nil {
						return err
					}
					if !names[domain] {
						result.Removed++
					}
				}
				return rows.Err()
			})
			if err != nil {
				return Preview{}, err
			}
		}
		result.Added = result.After - result.Before + result.Removed
	}
	if expected != m.Settings().Revision {
		return Preview{}, ErrConflict
	}
	return result, nil
}

// ApplyPreview never joins a background job with different approval semantics.
// Both the candidate checksum and edit token must still match at publication.
func (m *Manager) ApplyPreview(ctx context.Context, expected int64, name, checksum string) error {
	if expected <= 0 || m.Settings().Revision != expected {
		return ErrConflict
	}
	s, err := m.source(name)
	if err != nil {
		return err
	}
	data, err := m.fetch(ctx, s)
	if err != nil {
		return err
	}
	if data.unchanged {
		data.checksum = s.Checksum
	}
	if checksum == "" || data.checksum != checksum {
		return ErrConflict
	}
	return m.publish(ctx, s, data, true, expected)
}

// RestoreScope restores both flags atomically, including a disabled list's
// original profiles-only setting. Normal list and profile checks still apply.
func (m *Manager) RestoreScope(ctx context.Context, expected int64, name string, enabled, profilesOnly bool) error {
	if expected <= 0 {
		return ErrConflict
	}
	return m.commit(ctx, expected, all, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "UPDATE blocklists SET enabled=?,profiles_only=?,generation=generation+1 WHERE name=? AND (active IS NOT NULL OR ?=0)", enabled, profilesOnly, name, enabled)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			return ErrConflict
		}
		return nil
	})
}
