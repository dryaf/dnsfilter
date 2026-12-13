package policy

import (
	"context"
	"database/sql"
	"errors"
)

func (s *Snapshot) loadRules(ctx context.Context, tx *sql.Tx) error {
	s.rules = map[key]Rule{}
	return scanRows(ctx, tx, `SELECT d.name,r.scope,r.action,r.expires,r.schedule FROM custom_rules r JOIN domains d ON r.domain=d.id WHERE expires=0 OR expires>unixepoch()`, func(rows *sql.Rows) error {
		var r Rule
		if err := rows.Scan(&r.Domain, &r.Scope, &r.Action, &r.Expires, &r.Schedule); err != nil {
			return err
		}
		if err := r.SetSchedule(r.Schedule); err != nil {
			return err
		}
		s.rules[key{r.Domain, r.Scope == "suffix"}] = r
		return nil
	})
}

func (m *Manager) editRule(ctx context.Context, r Rule, expected int64) error {
	domain, err := Canonical(r.Domain)
	if err != nil {
		return err
	}
	if r.Scope != "exact" && r.Scope != "suffix" {
		return errors.New("expected exact or suffix")
	}
	if err := r.SetSchedule(r.Schedule); err != nil {
		return err
	}
	return m.commit(ctx, expected, rulesOnly, func(tx *sql.Tx) error {
		if r.Action == "revoke" {
			_, err := tx.ExecContext(ctx, "DELETE FROM custom_rules WHERE domain=(SELECT id FROM domains WHERE name=?) AND scope=?", domain, r.Scope)
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO domains(name) VALUES(?)", domain); err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO custom_rules(domain,scope,action,expires,schedule) VALUES((SELECT id FROM domains WHERE name=?),?,?,?,?)
  ON CONFLICT(domain,scope) DO UPDATE SET action=excluded.action, expires=excluded.expires, schedule=excluded.schedule
  WHERE action=excluded.action OR (expires>0 AND expires<=unixepoch())`, domain, r.Scope, r.Action, r.Expires, r.Schedule)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return errors.New("conflicting rule: revoke it first")
		}
		return nil
	})
}
