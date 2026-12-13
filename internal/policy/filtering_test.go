package policy

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestWeeklySchedule(t *testing.T) {
	var r Rule
	for _, bad := range []string{"sun", "@09:00-17:00", "fri,FRI@12:00-16:00", "daily@09:00-09:00", "daily@24:00-21:00", "sat@9:00-18:00", "weekday@11:00-15:00", "mon@11:00-11:60", "sat@09:00-20:30 UTC"} {
		if err := r.SetSchedule(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if err := r.SetSchedule("SAT,mon@22:00-06:00"); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2030, 1, 5, 22, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		offset, next time.Duration
		open         bool
	}{
		{-time.Second, 0, false}, {0, 8 * time.Hour, true}, {3 * time.Hour, 8 * time.Hour, true}, {8 * time.Hour, 48 * time.Hour, false},
		{48 * time.Hour, 56 * time.Hour, true}, {56 * time.Hour, 168 * time.Hour, false},
	} {
		open, next := r.window.state(start.Add(tc.offset).Unix())
		if open != tc.open || next != start.Add(tc.next).Unix() {
			t.Errorf("%v got %v, %v", tc, open, time.Unix(next, 0).UTC())
		}
	}
	r.Expires = start.Unix()
	if r.CanRun(start.Unix() - 10) {
		t.Error("rule expires before activation")
	}
}

func TestScheduleFallbackAndReload(t *testing.T) {
	m := profileManager(t)
	raw := strings.Replace(exampleProfiles, "action: deny", "action: deny, schedule: 'daily@20:00-08:00'", 1)
	publishProfiles(t, m, raw)
	execute(t, m, "allow ads.test suffix mon@21:00-22:00")
	execute(t, m, "deny x.ads.test exact mon@21:30-21:45")
	restart, err := NewWithProfiles(t.Context(), m.store, m.config, false, m.options)
	if err != nil {
		t.Fatal(err)
	}
	s := restart.Snapshot()
	sel := s.Select(netip.MustParseAddr("10.2.3.4"))
	base := time.Date(2030, 1, 7, 20, 0, 0, 0, time.UTC).Unix()
	for _, tc := range []struct {
		minute, next int64
		action       string
		profile      bool
	}{
		{-1, 0, "", false}, {0, 60, "deny", true}, {60, 90, "allow", false}, {90, 105, "deny", false},
		{105, 120, "allow", false}, {120, 720, "deny", true}, {720, 1440, "", false},
	} {
		d := s.MatchProfile("x.ads.test.", false, base+60*tc.minute, sel)
		if d.Action != tc.action || d.ProfileRule != tc.profile || d.Expires != base+60*tc.next {
			t.Errorf("%+v => %+v", tc, d)
		}
	}
	if d := s.Match("x.ads.test", false, base); d.Action != "" || d.Expires != base+3600 {
		t.Fatal("profile leaked or missed pending window", d)
	}
	changed, err := restart.PreviewProfiles(strings.Replace(raw, "20:00", "19:00", 1))
	if err != nil || changed.Changed == 0 {
		t.Error("schedule-only edit missing from preview", err)
	}
	if _, err := restart.PreviewProfiles(strings.Replace(raw, "20:00", "25:00", 1)); err == nil {
		t.Error("accepted invalid profile schedule")
	}
}

func TestScheduleLifetime(t *testing.T) {
	m := testManager(t)
	execute(t, m, "deny games.test suffix")
	execute(t, m, "allow games.test exact 192h mon@12:00-14:00")
	rules := m.Rules()
	if len(rules) != 2 || rules[0].Schedule != "mon@12:00-14:00" || rules[0].Expires == 0 {
		t.Fatal(rules)
	}
	start := time.Date(2030, 1, 7, 12, 0, 0, 0, time.UTC).Unix()
	r := rules[0]
	r.Expires = start + 30
	s := Snapshot{rules: map[key]Rule{{"games.test", false}: r, {"games.test", true}: rules[1]}}
	if d := s.Match("games.test", true, start); d.Action != "allow" || d.Expires != start+30 {
		t.Fatal(d)
	}
	if d := s.Match("games.test", true, start+30); d.Action != "deny" || d.Expires != 0 {
		t.Fatal(d)
	}
	if _, err := m.Execute(t.Context(), []string{"allow", "games.test", "exact", "bad@23:00-01:00"}); err == nil || !slices.Equal(rules, m.Rules()) {
		t.Fatal("invalid schedule changed policy")
	}
}

func TestFeedSyntax(t *testing.T) {
	for _, tc := range []struct {
		format, data string
		want         []string
	}{
		{"hosts", "# Number of entries: 4\n0.0.0.0 BÜCHER.test. x.test # comment\r\n::1 X.test\n127.0.0.1 game.test\n", []string{"xn--bcher-kva.test", "x.test", "game.test"}},
		{"adblock", "[Adblock Plus 2.0]\n! Sample\n||Ads.test^\n||ads.test^\n", []string{"ads.test"}},
	} {
		parsed, err := parse(t.Context(), strings.NewReader(tc.data), tc.format)
		if err != nil || !slices.Equal(parsed.names, tc.want) {
			t.Error(parsed, err)
		}
	}
	for format, lines := range map[string][]string{
		"hosts":   {"example.test", "1.2.3.4 name.test", "127.0.0.1", "::1 *.name.test", "0.0.0.0 ok.test 1.2.3.4"},
		"adblock": {"@@||ads.test^", "||ads.test^$third-party", "||*.test^", "ads.test##.ad", "/regex/", "||ads.test/path^", "ads.test", "||ads.test"},
	} {
		for _, line := range lines {
			if _, err := parse(t.Context(), strings.NewReader(line+"\n"), format); err == nil || !strings.Contains(err.Error(), "line 1") {
				t.Errorf("%s accepted %q or missed line number: %v", format, line, err)
			}
		}
	}
}

func TestFeedFormatsThroughRefresh(t *testing.T) {
	m := testManager(t)
	for _, format := range []string{"hosts", "adblock"} {
		data := "0.0.0.0 listed.test\n"
		if format == "adblock" {
			data = "||listed.test^\n"
		}
		writeList(t, m, data)
		execute(t, m, "add "+format+" "+format+" file:feed")
		execute(t, m, "refresh "+format)
		execute(t, m, "enable "+format)
		writeList(t, m, data+"@@||listed.test^\n")
		if _, err := m.Execute(t.Context(), []string{"refresh", format}); err == nil {
			t.Fatal("unsupported exception accepted")
		}
	}
	reloaded, err := New(t.Context(), m.store, m.config, true)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string][]string{"listed.test": {"hosts", "adblock"}, "sub.listed.test": {"adblock"}, "unlisted.test": nil} {
		if d := reloaded.Snapshot().Match(name, true, 0); !slices.Equal(d.Sources, want) {
			t.Error(name, d)
		}
	}
	for _, src := range reloaded.Sources() {
		if src.Name != src.Format || src.Failures != 1 || src.Entries != 1 {
			t.Error(src)
		}
	}
}

func TestScheduledCheckCommand(t *testing.T) {
	m := testManager(t)
	execute(t, m, "deny games.test suffix mon@21:00-07:00")
	for at, want := range map[string]string{"2030-01-07T21:00": "deny", "2030-01-08T06:59": "deny", "2030-01-08T07:00": ""} {
		d := execute(t, m, "check play.games.test "+at).(Decision)
		if d.Action != want {
			t.Error(at, d)
		}
	}
	if _, err := m.Execute(t.Context(), []string{"check", "games.test", "not-a-date"}); err == nil {
		t.Error("invalid time should not fall back to now")
	}
}
