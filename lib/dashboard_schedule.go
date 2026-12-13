package lib

import (
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/dryaf/dnsfilter/internal/policy"
)

type scheduleForm struct {
	Days     []string
	From, To string
}

func readSchedule(form url.Values) scheduleForm {
	return scheduleForm{Days: form["day"], From: form.Get("from"), To: form.Get("to")}
}

func (f scheduleForm) Weekdays() []string {
	return []string{"Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}
}

func (f scheduleForm) Selected(day string) bool { return slices.Contains(f.Days, day) }

func (f scheduleForm) Started() bool { return len(f.Days) > 0 || f.From != "" || f.To != "" }

func (f scheduleForm) apply(r *policy.Rule, now time.Time) string {
	if !f.Started() {
		return ""
	}
	if len(f.Days) == 0 || f.From == "" || f.To == "" {
		return "Select at least one weekday and both UTC times, or clear all schedule fields."
	}
	if err := r.SetSchedule(strings.Join(f.Days, ",") + "@" + f.From + "-" + f.To); err != nil {
		return "Invalid schedule. " + err.Error() + "."
	}
	if !r.CanRun(now.Unix()) {
		return "This rule would expire before its first scheduled window. Choose a longer duration or Permanent."
	}
	return ""
}

// Only the simulation uses the operator's time. Draft expiry and commit
// validation always use the gateway clock.
func (v *profilePage) simulationTime(form url.Values, now time.Time) (int64, error) {
	v.TestAt = form.Get("at")
	if v.TestAt == "" {
		return now.Unix(), nil
	}
	return policy.ParseTestTime(v.TestAt)
}

// Saved rule status always uses the gateway clock, even after a simulation.
func (v rulePage) ScheduleStatus(r policy.Rule) string {
	active, next := r.WindowAt(v.currentTime)
	if next == 0 {
		return "No more windows before expiry"
	}
	when := time.Unix(next, 0).UTC().Format("Mon 02 Jan · 15:04 UTC")
	if active {
		return "In window until " + when
	}
	return "Next window · " + when
}
