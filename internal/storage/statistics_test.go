package storage

import (
	"testing"
	"time"
)

func TestHourAndObservationRetention(t *testing.T) {
	ctx := t.Context()
	s := openStore(t, testPath(t))
	s.retention = Retention{time.Hour, 2 * time.Hour, time.Minute}
	at := time.Date(2026, 1, 1, 12, 59, 50, 0, time.UTC)
	event := Event{At: at.Unix(), Domain: "blocked.test.", Source: "family", Outcome: "confirmed", EDE: 17, QueryType: 1}
	second := event
	second.At += 20
	if err := s.Flush(ctx, []Event{event, second, second}, at.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	hours, err := s.Hours(ctx, at.Add(30*time.Second))
	if err != nil || len(hours) != 2 || hours[0].Count != 2 || hours[1].Count != 1 || hours[0].Start-hours[1].Start != 3600 {
		t.Fatalf("buckets %+v err=%v", hours, err)
	}
	rows, err := s.Observations(ctx, at.Add(79*time.Second))
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows=%+v err=%v", rows, err)
	}
	o := rows[0]
	if o.First != event.At || o.Last != second.At || o.Count != 3 || o.Expires != second.At+60 {
		t.Fatalf("dedup: %+v", o)
	}
	assertExpiredEvidence(t, s, at, event)
}
func assertExpiredEvidence(t *testing.T, s *Store, at time.Time, event Event) {
	t.Helper()
	ctx := t.Context()
	later := at.Add(80 * time.Second)
	if rows, err := s.Observations(ctx, later); err != nil || len(rows) != 0 {
		t.Fatal("expired rows visible")
	}
	event.At = later.Unix()
	if err := s.Flush(ctx, []Event{event}, later); err != nil {
		t.Fatal(err)
	}
	rows, err := s.Observations(ctx, later)
	if err != nil || len(rows) != 1 || rows[0].First != event.At || rows[0].Count != 1 {
		t.Fatalf("did not reset expired row: %+v %v", rows, err)
	}
	if err = s.PruneHistory(ctx, at.Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	checkValue(t, s.db, "SELECT count(*) FROM upstream_observations", "0")
	checkValue(t, s.db, "SELECT count(*) FROM statistics_hourly", "0")
}

func TestObservationKeyAndPurge(t *testing.T) {
	ctx := t.Context()
	s := openStore(t, testPath(t))
	now := time.Now()
	e := Event{At: now.Unix(), Domain: "blocked.test.", Source: "malware", EDE: 17, QueryType: 1, Outcome: "confirmed"}
	events := []Event{e, e, e, e, e}
	events[1].QueryType = 28
	events[2].Source = "ads"
	events[3].EDE = 15
	events[4].Domain = "another.test."
	if err := s.Flush(ctx, events, now); err != nil {
		t.Fatal(err)
	}
	checkValue(t, s.db, "SELECT count(*) FROM upstream_observations", "5")
	checkValue(t, s.db, "SELECT count(*) FROM domains", "0")
	if err := s.PurgeObservations(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Flush(ctx, events, now); err != nil {
		t.Fatal(err)
	}
	checkValue(t, s.db, "SELECT count(*) FROM upstream_observations", "0")
	checkValue(t, s.db, "SELECT sum(count) FROM statistics_hourly", "10")
	e.Epoch = s.Epoch()
	if err := s.Flush(ctx, []Event{e}, now); err != nil {
		t.Fatal(err)
	}
	checkValue(t, s.db, "SELECT count(*) FROM upstream_observations", "1")
	s.retention.Observations = time.Second
	if rows, err := s.Observations(ctx, now.Add(time.Second)); err != nil || len(rows) != 0 {
		t.Fatal("shortened retention ignored")
	}
}

func TestStatisticsAtomicFailure(t *testing.T) {
	s := openStore(t, testPath(t))
	now := time.Now()
	err := s.Flush(t.Context(), []Event{{At: now.Unix(), Outcome: "confirmed", Source: "ads", Domain: "bad.test.", EDE: 42}}, now)
	if err == nil || s.Metrics().WriteFailures != 1 {
		t.Fatal("invalid observation accepted")
	}
	checkValue(t, s.db, "SELECT count(*) FROM statistics_hourly", "0")
}

func TestWeeklyActivityRetention(t *testing.T) {
	s := openStore(t, testPath(t))
	now := time.Date(2026, 1, 1, 12, 30, 0, 0, time.UTC)
	var events []Event
	for _, hours := range []int{-157, -156, -2, -1, 0, 1} {
		events = append(events, Event{At: now.Add(time.Duration(hours) * time.Hour).Unix(), Source: "ads", Outcome: "confirmed"})
	}
	if err := s.Flush(t.Context(), events, now); err != nil {
		t.Fatal(err)
	}
	rows, err := s.WeeklyActivity(t.Context(), now)
	if err != nil || len(rows) != 2 {
		t.Fatal(rows, err)
	}
	var total int64
	for _, row := range rows {
		total += row.Count
	}
	if total != 4 {
		t.Error("included future or old values", rows)
	}
	s.retention.Statistics = 2 * time.Hour
	rows, err = s.WeeklyActivity(t.Context(), now)
	if err != nil || len(rows) != 1 || rows[0].Count != 2 {
		t.Fatal(rows, err)
	}
}
