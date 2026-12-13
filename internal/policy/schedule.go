package policy

import (
	"errors"
	"strings"
	"time"
)

// A window starts on the selected UTC weekdays. End may be on the next day.
// Compile at publication so matching reads neither strings nor time zone data.
type weeklyWindow struct {
	days       uint8
	start, end int
}

var weekdays = [...]string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

func parseDays(raw string) (uint8, error) {
	if raw == "daily" {
		return 127, nil
	}
	var days uint8
	for day := range strings.SplitSeq(raw, ",") {
		var bit uint8
		for i, name := range weekdays {
			if day == name {
				bit = 1 << i
				break
			}
		}
		if bit == 0 || days&bit != 0 {
			return 0, errors.New("use daily or unique weekdays such as mon,wed,fri")
		}
		days |= bit
	}
	return days, nil
}

func parseMinute(raw string) (int, error) {
	t, err := time.Parse("15:04", raw)
	if err != nil || len(raw) != 5 {
		return 0, errors.New("use two-digit UTC hours and minutes, such as 09:00")
	}
	return t.Hour()*60 + t.Minute(), nil
}

// SetSchedule validates the same syntax for the CLI, profile documents and
// dashboard. An empty string leaves the rule active until absolute expiry.
func (r *Rule) SetSchedule(raw string) error {
	if raw == "" {
		r.Schedule = ""
		r.window = weeklyWindow{}
		return nil
	}
	raw = strings.ToLower(raw)
	days, times, _ := strings.Cut(raw, "@")
	from, to, _ := strings.Cut(times, "-")
	mask, err := parseDays(days)
	if err != nil {
		return err
	}
	start, err := parseMinute(from)
	if err != nil {
		return err
	}
	end, err := parseMinute(to)
	if err != nil {
		return err
	}
	if start == end {
		return errors.New("choose different start and end times")
	}
	r.Schedule = raw
	r.window = weeklyWindow{mask, start, end}
	return nil
}

// state returns whether the window is open and the next UTC boundary.
// Yesterday's start can cover today even across the Saturday/Sunday boundary.
func (w weeklyWindow) state(now int64) (bool, int64) {
	t := time.Unix(now, 0).UTC()
	midnight := t.Truncate(24 * time.Hour).Unix()
	duration := w.end - w.start
	if duration < 0 {
		duration += 1440
	}
	for offset := -1; offset <= 7; offset++ {
		day := (int(t.Weekday()) + offset + 7) % 7
		if w.days&(1<<day) == 0 {
			continue
		}
		start := midnight + int64(offset*1440+w.start)*60
		if start > now {
			return false, start
		}
		if end := start + int64(duration)*60; end > now {
			return true, end
		}
	}
	panic("weekly window without a start day")
}

func earlier(a, b int64) int64 {
	if b != 0 && (a == 0 || b < a) {
		return b
	}
	return a
}

// Consider candidates in precedence order. A more specific inactive rule
// can take over during a cached fallback answer's lifetime.
type ruleMatch struct {
	winner Rule
	until  int64
}

func (m *ruleMatch) consider(rules map[key]Rule, k key, now int64) {
	if len(rules) == 0 || m.winner.Action != "" {
		return
	}
	r, ok := rules[k]
	if !ok {
		return
	}
	open, boundary := r.WindowAt(now)
	m.until = earlier(m.until, boundary)
	if open {
		m.winner = r
	}
}

// WindowAt returns whether the rule applies at this instant and when that
// changes. A rule expiring before its next window has no future boundary.
func (r Rule) WindowAt(now int64) (bool, int64) {
	if r.Expires != 0 && r.Expires <= now {
		return false, 0
	}
	if r.window.days == 0 {
		return true, r.Expires
	}
	open, next := r.window.state(now)
	if !open && r.Expires != 0 && r.Expires <= next {
		return false, 0
	}
	return open, earlier(next, r.Expires)
}

// CanRun reports whether a rule still has any active time before expiry.
func (r Rule) CanRun(now int64) bool {
	open, next := r.WindowAt(now)
	return open || next != 0
}

// ParseTestTime interprets the CLI and dashboard simulation clock in UTC.
func ParseTestTime(raw string) (int64, error) {
	instant, err := time.Parse("2006-01-02T15:04", raw)
	if err != nil || len(raw) != 16 || instant.Unix() <= 0 {
		return 0, errors.New("use a UTC time in YYYY-MM-DDTHH:MM format after the Unix epoch")
	}
	return instant.Unix(), nil
}
