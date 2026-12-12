package policy

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestPreviewAndGuardedEdit(t *testing.T) {
	m := testManager(t)
	ctx := t.Context()
	writeList(t, m, "a.test\nb.test\n")
	execute(t, m, "add demo domains file:feed")
	execute(t, m, "refresh demo")
	execute(t, m, "enable demo")
	rev := m.Settings().Revision
	writeList(t, m, "b.test\nc.test\nd.test\n")
	v, err := m.Preview(ctx, rev, "demo")
	if err != nil || v.Before != 2 || v.After != 3 || v.Added != 2 || v.Removed != 1 || m.Settings().Revision != rev {
		t.Fatal(v, err)
	}
	writeList(t, m, "d.test\n")
	if err = m.ApplyPreview(ctx, rev, "demo", v.Checksum); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if m.Snapshot().Match("a.test", true, 0).Action != "deny" {
		t.Fatal("preview published")
	}
	writeList(t, m, "b.test\nc.test\nd.test\n")
	if err = m.ApplyPreview(ctx, rev, "demo", v.Checksum); err != nil {
		t.Fatal(err)
	}
	if m.Snapshot().Match("a.test", true, 0).Action != "" {
		t.Fatal("refresh not published")
	}
	if err = m.Edit(ctx, rev, []string{"disable", "demo"}); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	rev = m.Settings().Revision
	if err = m.Edit(ctx, rev, []string{"rollback", "demo"}); err != nil {
		t.Fatal(err)
	}
	if m.Snapshot().Match("a.test", true, 0).Action != "deny" {
		t.Fatal("rollback not published")
	}
	checkUpdateHistory(t, m)
}
func checkUpdateHistory(t *testing.T, m *Manager) {
	t.Helper()
	jobs, err := m.store.Updates(t.Context(), time.Now(), 10)
	if err != nil || len(jobs) != 2 {
		t.Fatal(jobs, err)
	}
}

func TestConcurrentDashboardWriters(t *testing.T) {
	m := testManager(t)
	rev := m.Settings().Revision
	var successes atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			err := m.Edit(t.Context(), rev, []string{"history", "10"})
			if err == nil {
				successes.Add(1)
			} else if !errors.Is(err, ErrConflict) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	restarted, err := New(t.Context(), m.store, m.config, false)
	if err != nil || restarted.Settings() != (Settings{Revision: rev + 1, HistoryRows: 10}) || successes.Load() != 1 {
		t.Fatal("settings not committed exactly once", err)
	}
	rev = restarted.Settings().Revision
	execute(t, restarted, "deny cli.test exact")
	if err = restarted.Edit(t.Context(), rev, []string{"revoke", "cli.test", "exact"}); !errors.Is(err, ErrConflict) {
		t.Fatal("CLI change overwritten", err)
	}
	for _, args := range [][]string{{"history", "99"}, {"add", "evil"}, {"allow", "x.test", "exact", "0s"}} {
		if err = restarted.Edit(t.Context(), restarted.Settings().Revision, args); err == nil {
			t.Fatal(args)
		}
	}
}

func TestRefreshStatusPreservesApproval(t *testing.T) {
	m := profileManager(t)
	writeList(t, m, "a.test\n")
	execute(t, m, "add demo domains file:feed")
	execute(t, m, "refresh demo")
	execute(t, m, "enable demo")
	v, err := m.PreviewProfiles(exampleProfiles)
	if err != nil {
		t.Fatal(err)
	}
	execute(t, m, "refresh demo")
	writeList(t, m, "invalid\n")
	if err = m.refresh(t.Context(), "demo", ""); err == nil {
		t.Fatal("expected invalid update")
	}
	if m.Sources()[0].Failures != 1 || m.Settings().Revision != v.Revision {
		t.Fatal("metadata invalidated approval")
	}
	if err = m.ApplyProfiles(t.Context(), v.Document, v.Revision, v.Checksum); err != nil {
		t.Fatal(err)
	}
	v, err = m.PreviewProfiles(emptyProfiles)
	if err != nil {
		t.Fatal(err)
	}
	writeList(t, m, "b.test\n")
	execute(t, m, "refresh demo")
	if err = m.ApplyProfiles(t.Context(), v.Document, v.Revision, v.Checksum); !errors.Is(err, ErrConflict) {
		t.Fatal("content change accepted stale approval", err)
	}
}
