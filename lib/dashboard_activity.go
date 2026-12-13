package lib

import (
	"fmt"
	"time"

	"github.com/dryaf/dnsfilter/internal/storage"
)

// The ring holds counters only. A peer's names still have the shorter event TTL.
type activityRing [24]activityBucket

type activityBucket struct {
	hour                          int64
	Requests, Confirmed, Inferred uint64
}

func (b *activityBucket) add(outcome string, n uint64) {
	b.Requests += n
	switch outcome {
	case confirmed:
		b.Confirmed += n
	case inferred:
		b.Inferred += n
	}
}

func (a *activityRing) record(at time.Time, outcome string) {
	h := at.UTC().Truncate(time.Hour).Unix()
	b := &a[at.UTC().Hour()]
	if b.hour != h {
		*b = activityBucket{hour: h}
	}
	b.add(outcome, 1)
}

type activityBar struct {
	activityBucket
	Label, Tick         string
	Height, BlockHeight float64
}

type activityChart struct {
	Title, Note string
	Bars        []activityBar
	Peak        uint64
}

func (a *activityRing) chart(now time.Time) activityChart {
	c := activityChart{Title: "Last 24 hours", Note: "UTC · Current hour is partial"}
	for i := 0; i < 24; i++ {
		t := now.UTC().Truncate(time.Hour).Add(time.Duration(i-23) * time.Hour)
		bar := activityBar{Label: t.Format("02 Jan · 15:00")}
		if b := a[t.Hour()]; b.hour == t.Unix() {
			bar.activityBucket = b
		}
		if i%4 == 0 || i == 23 {
			bar.Tick = t.Format("15")
		}
		c.Bars = append(c.Bars, bar)
	}
	return c.scale()
}

func weeklyChart(now time.Time, rows []storage.Hour) activityChart {
	c := activityChart{Title: "Last 7 days", Note: "Saved hourly counts · Limited by retention and flush delay · UTC"}
	start := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, -6)
	for i := 0; i < 7; i++ {
		t := start.AddDate(0, 0, i)
		c.Bars = append(c.Bars, activityBar{Label: t.Format("Mon 02 Jan"), Tick: t.Format("Mon")})
	}
	for _, r := range rows {
		if r.Start >= start.Unix() && r.Start <= now.Unix() && r.Count > 0 {
			c.Bars[(r.Start-start.Unix())/86400].add(r.Outcome, uint64(r.Count))
		}
	}
	return c.scale()
}

func (c activityChart) scale() activityChart {
	for _, b := range c.Bars {
		c.Peak = max(c.Peak, b.Requests)
	}
	for i := range c.Bars {
		b := &c.Bars[i]
		b.Height = 100 * float64(b.Requests) / float64(max(c.Peak, 1))
		b.BlockHeight = 100 * float64(b.Confirmed) / float64(max(c.Peak, 1))
	}
	return c
}

func (b activityBar) Description() string {
	return fmt.Sprintf("%s UTC · %d requests · %d confirmed · %d inferred", b.Label, b.Requests, b.Confirmed, b.Inferred)
}

// Both parts of the overview must represent the same set of requests.
func (a *accounting) overview(now time.Time) (DecisionMetrics, activityChart) {
	a.mu.Lock()
	totals, activity := a.totals, a.activity
	a.mu.Unlock()
	return totals.calculated(), activity.chart(now)
}
