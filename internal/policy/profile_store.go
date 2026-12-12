package policy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// Read profiles and their references in the writer's transaction. No DNS
// lookup ever consults the database.
func readProfiles(ctx context.Context, tx *sql.Tx) (ProfileSet, error) {
	doc := ProfileSet{Profiles: []Profile{}, Assignments: []Assignment{}}
	positions := make(map[string]int)
	err := scanRows(ctx, tx, "SELECT id,disabled,primary_role,ad_mode FROM profiles ORDER BY id", func(row *sql.Rows) error {
		var p Profile
		if err := row.Scan(&p.ID, &p.Disabled, &p.Primary, &p.Ads); err != nil {
			return err
		}
		positions[p.ID] = len(doc.Profiles)
		doc.Profiles = append(doc.Profiles, p)
		return nil
	})
	if err != nil {
		return doc, err
	}
	err = scanRows(ctx, tx, "SELECT profile,source FROM profile_lists ORDER BY profile,source", func(row *sql.Rows) error {
		var id, source string
		if err := row.Scan(&id, &source); err != nil {
			return err
		}
		i, ok := positions[id]
		if !ok {
			return errors.New("list references unknown profile")
		}
		doc.Profiles[i].Lists = append(doc.Profiles[i].Lists, source)
		return nil
	})
	if err != nil {
		return doc, err
	}
	err = scanRows(ctx, tx, `SELECT r.profile,d.name,r.scope,r.action,r.expires FROM profile_rules r
 LEFT JOIN domains d ON r.domain=d.id WHERE expires=0 OR expires>unixepoch()
 ORDER BY r.profile,d.name,r.scope`, func(row *sql.Rows) error {
		var id string
		var r Rule
		if err := row.Scan(&id, &r.Domain, &r.Scope, &r.Action, &r.Expires); err != nil {
			return err
		}
		i, ok := positions[id]
		if !ok {
			return errors.New("rule references unknown profile")
		}
		doc.Profiles[i].Rules = append(doc.Profiles[i].Rules, r)
		return nil
	})
	if err != nil {
		return doc, err
	}
	err = scanRows(ctx, tx, "SELECT cidr,coalesce(profile,'default') FROM profile_assignments ORDER BY cidr", func(row *sql.Rows) error {
		var a Assignment
		if err := row.Scan(&a.CIDR, &a.Profile); err != nil {
			return err
		}
		doc.Assignments = append(doc.Assignments, a)
		return nil
	})
	return doc, err
}

func scanRows(ctx context.Context, tx *sql.Tx, query string, scan func(*sql.Rows) error) error {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := scan(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

func replaceProfiles(ctx context.Context, tx *sql.Tx, doc ProfileSet) error {
	// Explicit default assignments have a NULL foreign key and do not cascade.
	if _, err := tx.ExecContext(ctx, "DELETE FROM profile_assignments"); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM profiles"); err != nil {
		return err
	}
	for _, p := range doc.Profiles {
		if _, err := tx.ExecContext(ctx, "INSERT INTO profiles VALUES(?,?,?,?)", p.ID, p.Disabled, p.Primary, p.Ads); err != nil {
			return err
		}
		for _, id := range p.Lists {
			if _, err := tx.ExecContext(ctx, "INSERT INTO profile_lists VALUES(?,?)", p.ID, id); err != nil {
				return err
			}
		}
		for _, r := range p.Rules {
			if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO domains(name) VALUES(?)", r.Domain); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO profile_rules VALUES(?,(SELECT id FROM domains WHERE name=?),?,?,?)", p.ID, r.Domain, r.Scope, r.Action, r.Expires); err != nil {
				return err
			}
		}
	}
	for _, a := range doc.Assignments {
		if _, err := tx.ExecContext(ctx, "INSERT INTO profile_assignments VALUES(?,nullif(?,'default'))", a.CIDR, a.Profile); err != nil {
			return err
		}
	}
	return nil
}

// Profile-only edits retain the shared global rules and domain index. Global
// edits rotate the base generation, invalidating every dependent answer.
func (m *Manager) buildSnapshot(ctx context.Context, tx *sql.Tx, kind rebuild, sources []Source) (*Snapshot, error) {
	prev := m.Snapshot()
	next := &Snapshot{}
	if kind == profilesOnly {
		next.Generation, next.lists, next.rules = prev.Generation, prev.lists, prev.rules
	} else {
		next.Generation = generation.Add(1)
		if err := next.loadRules(ctx, tx); err != nil {
			return nil, err
		}
		if kind == rulesOnly {
			next.lists = prev.lists
		} else if err := next.loadLists(ctx, tx, sources); err != nil {
			return nil, err
		}
	}
	if kind == rulesOnly {
		next.profiles = prev.profiles
		return next, nil
	}
	var old *profileIndex
	if prev != nil {
		old = prev.profiles
	}
	doc, err := readProfiles(ctx, tx)
	if err != nil {
		return nil, err
	}
	next.profiles, err = compileProfiles(doc, m.options, sources, old)
	if err != nil {
		return nil, fmt.Errorf("load profiles: %w", err)
	}
	return next, nil
}
