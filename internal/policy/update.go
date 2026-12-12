package policy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strings"
	"time"
)

// A job owns its input revision until publication. Other sources and
// administrator edits can proceed while a slow download is in flight.
func (m *Manager) refresh(ctx context.Context, name, approval string) error {
	_, err, _ := m.jobs.Do(name, func() (any, error) {
		s, err := m.source(name)
		if err != nil {
			return nil, err
		}
		data, err := m.fetch(ctx, s)
		if err == nil && approval != "" && approval != data.checksum {
			err = errors.New("candidate differs from approved checksum")
		}
		if err == nil {
			err = m.publish(ctx, s, data, approval != "", 0)
		}
		if err != nil && ctx.Err() == nil {
			err = errors.Join(err, m.failed(ctx, s, data, err))
		}
		return nil, err
	})
	return err
}

func (m *Manager) failed(ctx context.Context, s Source, data candidate, cause error) error {
	delay := min(m.config.UpdateInterval, m.config.RetryInterval<<min(s.Failures, 6))
	return m.commit(ctx, 0, refreshStatus, func(tx *sql.Tx) error {
		if err := m.checkCurrent(s); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE blocklists SET failures=failures+1,last_error=?,next_check=? WHERE id=?", cause.Error(), time.Now().Add(delay).Unix(), s.id); err != nil {
			return err
		}
		return history(ctx, tx, s, "failed: "+cause.Error(), data)
	})
}

func history(ctx context.Context, tx *sql.Tx, source Source, outcome string, data candidate) error {
	count := len(data.names)
	if data.unchanged {
		count = source.Entries
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO update_history(source,checked,outcome,checksum,entries,active_revision)
	 SELECT name,unixepoch(),?,?,?,active FROM blocklists WHERE id=?`, outcome, data.checksum, count, source.id)
	return err
}

func (m *Manager) publish(ctx context.Context, s Source, data candidate, approved bool, expected int64) error {
	changed := !data.unchanged && s.Checksum != data.checksum
	kind := metadata
	if !changed {
		kind = refreshStatus
	} else if s.Enabled {
		kind = all
	}
	// Schedule the next check within five percent of the configured interval.
	interval := m.config.UpdateInterval
	jitter := rand.N(interval/10) - interval/20 // #nosec G404 -- scheduling jitter only
	return m.commit(ctx, expected, kind, func(tx *sql.Tx) error {
		if err := m.checkCurrent(s); err != nil {
			return err
		}
		outcome := "unchanged"
		if changed {
			if err := activate(ctx, tx, s, data, approved); err != nil {
				return err
			}
			outcome = "activated"
		} else if !data.unchanged {
			if _, err := tx.ExecContext(ctx, "UPDATE revisions SET etag=?,modified=? WHERE id=?", data.etag, data.modified, s.Active); err != nil {
				return err
			}
		} else {
			data.checksum = s.Checksum
			outcome = "not modified"
		}
		if _, err := tx.ExecContext(ctx, `UPDATE blocklists SET last_success=unixepoch(),next_check=?,failures=0,last_error='',generation=generation+1 WHERE id=?`, time.Now().Add(interval+jitter).Unix(), s.id); err != nil {
			return err
		}
		return history(ctx, tx, s, outcome, data)
	})
}

func activate(ctx context.Context, tx *sql.Tx, s Source, data candidate, approved bool) error {
	n := len(data.names)
	if n == 0 {
		return errors.New("empty revision")
	}
	res, err := tx.ExecContext(ctx, "INSERT INTO revisions(list_id,checksum,entries,etag,modified,created) VALUES(?,?,?,?,?,unixepoch())", s.id, data.checksum, n, data.etag, data.modified)
	if err != nil {
		return err
	}
	revision, err := res.LastInsertId()
	if err != nil {
		return err
	}
	if err = insertMembers(ctx, tx, revision, data.names); err != nil {
		return err
	}
	if s.Active != 0 && !approved {
		var common int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM domain_sources a JOIN domain_sources b ON a.domain=b.domain WHERE a.revision=? AND b.revision=?`, s.Active, revision).Scan(&common); err != nil {
			return err
		}
		if n*4 < s.Entries*3 || max(n, s.Entries) >= 100 && (common*4 < s.Entries*3 || n*2 > s.Entries*3) {
			return fmt.Errorf("large change (%d to %d, %d retained), review then run refresh %s %s", s.Entries, n, common, s.Name, data.checksum)
		}
	}
	if _, err = tx.ExecContext(ctx, "UPDATE blocklists SET previous=active,active=? WHERE id=?", revision, s.id); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "DELETE FROM revisions WHERE list_id=? AND id NOT IN (?,?)", s.id, revision, s.Active)
	return err
}

// Batch both inserts to bound the number of driver calls for large feeds.
func insertMembers(ctx context.Context, tx *sql.Tx, revision int64, names []string) error {
	for len(names) > 0 {
		n := min(len(names), 500)
		args := make([]any, n+1)
		args[0] = revision
		for i, name := range names[:n] {
			args[i+1] = name
		}
		// #nosec G202 -- only fixed placeholders are repeated. All names are bound parameters.
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO domains(name) VALUES "+strings.Repeat("(?),", n-1)+"(?)", args[1:]...); err != nil {
			return err
		}
		// #nosec G202 -- only fixed placeholders are repeated. All names are bound parameters.
		res, err := tx.ExecContext(ctx, "INSERT INTO domain_sources SELECT ?,id FROM domains WHERE name IN ("+strings.Repeat("?,", n-1)+"?)", args...)
		if err != nil {
			return err
		}
		if count, err := res.RowsAffected(); err != nil || count != int64(n) {
			return errors.New("incomplete staged membership")
		}
		names = names[n:]
	}
	return nil
}

// Run refreshes due lists at startup and then checks persisted deadlines.
// A failure never removes the last usable revision.
func (m *Manager) Run(ctx context.Context, cleanupInterval time.Duration) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	cleanup := time.NewTicker(cleanupInterval)
	defer cleanup.Stop()
	for {
		for _, s := range m.Sources() {
			if ctx.Err() != nil {
				return
			}
			if s.Enabled && s.Next <= time.Now().Unix() {
				if err := m.refresh(ctx, s.Name, ""); err != nil && ctx.Err() == nil {
					slog.Warn("blocklist update failed", "source", s.Name, "error", err)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-cleanup.C:
			if err := m.cleanup(ctx); err != nil && ctx.Err() == nil {
				slog.Warn("policy cleanup failed", "error", err)
			}
		case <-tick.C:
		}
	}
}
