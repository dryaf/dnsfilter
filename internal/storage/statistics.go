package storage

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Retention windows apply independently of DNS answer TTLs.
type Retention struct {
	UpdateHistory time.Duration `yaml:"update_history"`
	Statistics    time.Duration `yaml:"statistics"`
	Observations  time.Duration `yaml:"upstream_observations"`
}

// DefaultRetention sets the list history, anonymous statistics and observation limits.
func DefaultRetention() Retention {
	return Retention{30 * 24 * time.Hour, 90 * 24 * time.Hour, 7 * 24 * time.Hour}
}

// Validate checks the time resolution used by the persistent tables.
func (r Retention) Validate() error {
	if r.Statistics < time.Hour || r.Statistics%time.Hour != 0 {
		return errors.New("database.retention.statistics must be positive whole hours")
	}
	for _, d := range []time.Duration{r.Observations, r.UpdateHistory} {
		if d < time.Second || d%time.Second != 0 {
			return errors.New("database retention windows must be positive whole seconds")
		}
	}
	return nil
}

// Hour is a single anonymous UTC bucket, keyed by its starting Unix second.
type Hour struct {
	Label   string `json:"label"`
	Start   int64  `json:"hour_unix"`
	Outcome string `json:"outcome"`
	Source  string `json:"source"`
	Count   int64  `json:"count"`
}

// Observation contains only validated filtering evidence.
type Observation struct {
	Label     string `json:"label"`
	Domain    string `json:"domain"`
	Role      string `json:"resolver_role"`
	EDE       uint16 `json:"ede"`
	QueryType uint16 `json:"query_type"`
	First     int64  `json:"first_seen"`
	Last      int64  `json:"last_seen"`
	Count     int64  `json:"count"`
	Expires   int64  `json:"expires"`
}

// Event has no client identifier. Domain is populated only for opted-in,
// fresh upstream EDE observations. Empty Outcome disables hourly aggregation.
type Event struct {
	At              int64
	Outcome, Source string
	Domain          string
	EDE, QueryType  uint16
	Epoch           uint64
}

// Epoch invalidates pending observations when an administrator purges them.
func (s *Store) Epoch() uint64 { return s.purgeEpoch.Load() }

type bucket struct {
	hour            int64
	outcome, source string
}

// Flush saves a bounded batch atomically. Use event timestamps so delayed writes
// do not extend retention or move requests across UTC hour boundaries.
func (s *Store) Flush(ctx context.Context, events []Event, now time.Time) error {
	hours := map[bucket]int{}
	for _, e := range events {
		if e.Outcome != "" {
			hours[bucket{e.At - e.At%3600, e.Outcome, e.Source}]++
		}
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		for k, n := range hours {
			if k.hour <= now.Add(-s.retention.Statistics).Unix() {
				continue
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO statistics_hourly VALUES(?,?,?,?)
    ON CONFLICT(hour,outcome,source) DO UPDATE SET count=count+excluded.count`, k.hour, k.outcome, k.source, n); err != nil {
				return err
			}
		}
		for _, e := range events {
			if e.Domain == "" || e.Epoch != s.Epoch() {
				continue
			}
			if err := s.observe(ctx, tx, e, now); err != nil {
				return err
			}
		}
		return nil
	}, false)
}

func (s *Store) observe(ctx context.Context, tx *sql.Tx, e Event, now time.Time) error {
	expires := e.At + int64(s.retention.Observations/time.Second)
	if expires <= now.Unix() {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO upstream_observations
 (domain,resolver_role,ede,query_type,first_seen,last_seen,count,expires) VALUES (?,?,?,?,?,?,1,?)
 ON CONFLICT(domain,resolver_role,ede,query_type) DO UPDATE SET
 first_seen=CASE WHEN min(expires,last_seen+?)<=excluded.last_seen THEN excluded.first_seen ELSE min(first_seen,excluded.first_seen) END,
 last_seen=max(last_seen,excluded.last_seen),
 count=CASE WHEN min(expires,last_seen+?)<=excluded.last_seen THEN 1 ELSE count+1 END,
 expires=CASE WHEN last_seen<=excluded.last_seen THEN excluded.expires ELSE expires END`,
		e.Domain, e.Source, e.EDE, e.QueryType, e.At, e.At, expires, int64(s.retention.Observations/time.Second), int64(s.retention.Observations/time.Second))
	return err
}

// PurgeObservations also invalidates queued observations. The same serialized
// connection orders this barrier relative to all flushes. Hourly data survives.
func (s *Store) PurgeObservations(ctx context.Context) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		s.purgeEpoch.Add(1)
		_, err := tx.ExecContext(ctx, "DELETE FROM upstream_observations")
		return err
	})
}

// Observations reports only unexpired evidence to the restricted local CLI.
// A shorter configured window takes effect even before the next cleanup.
func (s *Store) Observations(ctx context.Context, now time.Time) ([]Observation, error) {
	seconds := int64(s.retention.Observations / time.Second)
	rows, err := s.db.QueryContext(ctx, `SELECT domain,resolver_role,ede,query_type,first_seen,last_seen,count,min(expires,last_seen+?)
 FROM upstream_observations WHERE expires>? AND last_seen>? ORDER BY last_seen DESC LIMIT 1000`, seconds, now.Unix(), now.Unix()-seconds)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Observation{}
	for rows.Next() {
		var o Observation
		if err := rows.Scan(&o.Domain, &o.Role, &o.EDE, &o.QueryType, &o.First, &o.Last, &o.Count, &o.Expires); err != nil {
			return nil, err
		}
		o.Label = DisplaySource(o.Role)
		out = append(out, o)
	}
	return out, rows.Err()
}

// Hours returns retained anonymous buckets, including the current partial hour.
func (s *Store) Hours(ctx context.Context, now time.Time) ([]Hour, error) {
	return s.RecentHours(ctx, now, -1)
}

// RecentHours limits aggregate reads at the database. A negative limit returns all rows.
func (s *Store) RecentHours(ctx context.Context, now time.Time, limit int) ([]Hour, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT hour,outcome,source,count FROM statistics_hourly WHERE hour>? ORDER BY hour DESC,outcome,source LIMIT ?`, now.Add(-s.retention.Statistics).Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Hour{}
	for rows.Next() {
		var h Hour
		if err := rows.Scan(&h.Start, &h.Outcome, &h.Source, &h.Count); err != nil {
			return nil, err
		}
		h.Label = DisplaySource(h.Source)
		out = append(out, h)
	}
	return out, rows.Err()
}

// PruneHistory bounds each deletion and runs even when collection is disabled.
func (s *Store) PruneHistory(ctx context.Context, now time.Time) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM update_history WHERE id IN (SELECT id FROM update_history WHERE checked<=? LIMIT 2000)`, now.Add(-s.retention.UpdateHistory).Unix()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM statistics_hourly WHERE (hour,outcome,source) IN
   (SELECT hour,outcome,source FROM statistics_hourly WHERE hour<=? LIMIT 2000)`, now.Add(-s.retention.Statistics).Unix()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM upstream_observations WHERE (domain,resolver_role,ede,query_type) IN
   (SELECT domain,resolver_role,ede,query_type FROM upstream_observations WHERE expires<=? OR last_seen<=? LIMIT 2000)`, now.Unix(), now.Add(-s.retention.Observations).Unix())
		return err
	})
}

// DisplaySource labels a filtering role or local list ID.
func DisplaySource(role string) string {
	switch role {
	case "family":
		return "Family filter"
	case "malware":
		return "Malware filter"
	case "ads":
		return "Ads filter"
	case "profile-rule":
		return "Profile rule"
	case "custom":
		return "Custom rule"
	default:
		return strings.TrimPrefix(role, "list:")
	}
}

// Update is a completed source check, without the download location.
type Update struct {
	Source, Outcome string
	Checked         int64
	Entries         int
}

// Updates excludes expired checks even between cleanup runs.
func (s *Store) Updates(ctx context.Context, now time.Time, limit int) ([]Update, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT source,checked,outcome,entries FROM update_history
 WHERE checked>? ORDER BY checked DESC,id DESC LIMIT ?`, now.Add(-s.retention.UpdateHistory).Unix(), min(50, max(1, limit)))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var updates []Update
	for rows.Next() {
		var u Update
		if err := rows.Scan(&u.Source, &u.Checked, &u.Outcome, &u.Entries); err != nil {
			return nil, err
		}
		updates = append(updates, u)
	}
	return updates, rows.Err()
}

// WeeklyActivity groups retained counters independently of the raw table's row limit.
func (s *Store) WeeklyActivity(ctx context.Context, now time.Time) ([]Hour, error) {
	start := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -6)
	rows, err := s.db.QueryContext(ctx, `SELECT hour/86400*86400 AS day,outcome,sum(count)
 FROM statistics_hourly WHERE hour>=? AND hour>? AND hour<=? GROUP BY day,outcome`, start.Unix(), now.Add(-s.retention.Statistics).Unix(), now.Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var result []Hour
	for rows.Next() {
		var h Hour
		if err := rows.Scan(&h.Start, &h.Outcome, &h.Count); err != nil {
			return nil, err
		}
		result = append(result, h)
	}
	return result, rows.Err()
}
