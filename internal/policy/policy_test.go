package policy

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dryaf/dnsfilter/internal/storage"
)

func testManager(t testing.TB) *Manager {
	t.Helper()
	dir := t.TempDir()
	cfg := Defaults()
	cfg.ImportDir = dir
	store, err := storage.Open(t.Context(), filepath.Join(dir, "state", "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	m, err := New(t.Context(), store, cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func execute(t testing.TB, m *Manager, command string) any {
	t.Helper()
	v, err := m.Execute(t.Context(), strings.Fields(command))
	if err != nil {
		t.Fatalf("%s: %v", command, err)
	}
	return v
}

func writeList(t testing.TB, m *Manager, data string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(m.config.ImportDir, "feed"), []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestParse(t *testing.T) {
	for _, bad := range []string{"", "# empty", "ad.test", "<html>\n", "0.0.0.0 ad.test\n", "127.0.0.1\n", "||ad.test^\n", "@@ad.test\n", "*.ad.test\n", "/ad.test/\n", "a..test\n", "a_.test\n", "# Number of entries: 2\na.test\n", strings.Repeat("x", maxLine) + "\n"} {
		if _, err := parse(t.Context(), strings.NewReader(bad), "domains"); err == nil {
			t.Errorf("accepted %.40q", bad)
		}
	}
	data, err := parse(t.Context(), strings.NewReader("# header\n*.BÜCHER.test.\r\nxn--bcher-kva.test\n"), "wildcard")
	if err != nil || !slices.Equal(data.names, []string{"xn--bcher-kva.test"}) {
		t.Fatalf("%+v %v", data, err)
	}
}

func TestSourcesAndRecovery(t *testing.T) {
	m := testManager(t)
	if _, err := New(t.Context(), m.store, m.config, true); err == nil {
		t.Fatal("cold local start should fail")
	}
	writeList(t, m, "ad.test\nAD.test.\nother.test\n")
	for _, name := range []string{"domains", "wildcard"} {
		execute(t, m, "add "+name+" "+name+" file:feed")
		execute(t, m, "refresh "+name)
		execute(t, m, "enable "+name)
	}
	if s := m.Sources()[0]; s.Entries != 2 || s.Active == 0 || s.Stale {
		t.Fatalf("%+v", s)
	}
	old := m.Snapshot()
	for name, want := range map[string][]string{"ad.test": {"domains", "wildcard"}, "x.ad.TEST.": {"wildcard"}, "bad.test": nil} {
		if got := old.Match(name, true, 0).Sources; !slices.Equal(got, want) {
			t.Fatalf("%s got %v", name, got)
		}
	}
	execute(t, m, "remove wildcard")
	if m.Snapshot().Match("x.ad.test", true, 0).Action != "" || m.Snapshot().Match("ad.test", true, 0).Action != "deny" || old.Match("x.ad.test", true, 0).Action != "deny" {
		t.Fatal("membership or immutable snapshot corrupted")
	}
	exported := execute(t, m, "export domains").(map[string]any)
	if exported["format"] != "domains" || len(exported["domains"].([]string)) != 2 {
		t.Fatal("export lost semantics")
	}
	testRevisionRecovery(t, m)
}

func testRevisionRecovery(t *testing.T, m *Manager) {
	writeList(t, m, "one.test\ntwo.test\n")
	execute(t, m, "refresh domains")
	execute(t, m, "rollback domains")
	if m.Snapshot().Match("ad.test", true, 0).Action != "deny" {
		t.Fatal("rollback failed")
	}
	writeList(t, m, "<html>\n")
	if err := m.refresh(t.Context(), "domains", ""); err == nil {
		t.Fatal("accepted HTML")
	}
	if s := m.Sources()[0]; s.Failures != 1 || s.Next <= time.Now().Unix() || s.LastError == "" {
		t.Fatalf("%+v", s)
	}
	writeList(t, m, "single.test\n")
	err := m.refresh(t.Context(), "domains", "")
	if err == nil || !strings.Contains(err.Error(), "large change") {
		t.Fatalf("expected review: %v", err)
	}
	fields := strings.Fields(err.Error())
	if err = m.refresh(t.Context(), "domains", "wrong"); err == nil {
		t.Fatal("wrong checksum")
	}
	execute(t, m, "refresh domains "+fields[len(fields)-1])
	if err = os.Remove(filepath.Join(m.config.ImportDir, "feed")); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(t.Context(), m.store, m.config, true)
	if err != nil || restarted.Snapshot().Match("single.test", true, 0).Action != "deny" {
		t.Fatalf("offline restart: %v", err)
	}
	if err = restarted.change(t.Context(), "disable", "domains", 0); err == nil {
		t.Fatal("removed last required source")
	}
	if err = restarted.cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestRulePrecedenceAndExpiry(t *testing.T) {
	m := testManager(t)
	execute(t, m, "deny ad.test suffix")
	execute(t, m, "allow shop.ad.test suffix")
	execute(t, m, "deny shop.ad.test exact 1h")
	if _, err := m.Execute(t.Context(), []string{"allow", "shop.ad.test", "exact"}); err == nil {
		t.Fatal("accepted contradiction")
	}
	s := m.Snapshot()
	d := s.Match("shop.AD.test.", false, time.Now().Unix())
	if d.Action != "deny" || d.Expires == 0 || s.Match("shop.ad.test", false, d.Expires).Action != "allow" || s.Match("a.shop.ad.test", false, 0).Action != "allow" {
		t.Fatalf("precedence: %+v", d)
	}
	execute(t, m, "revoke shop.ad.test exact")
	if m.Snapshot().Match("shop.ad.test", true, 0).Action != "allow" {
		t.Fatal("revoke")
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSeedConditionalAndStaleFetch(t *testing.T) {
	base := testManager(t)
	c := base.config
	c.SeedPresets = []string{Preset}
	m, err := New(t.Context(), base.store, c, false)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	m.client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		status := 200
		switch calls.Add(1) {
		case 2:
			if r.Header.Get("If-None-Match") != "version1" {
				t.Error("missing validator")
			}
			status = 304
		case 3:
			close(started)
			<-release
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Etag": {"version1"}}, Body: io.NopCloser(strings.NewReader("ad.test\n"))}, nil
	})
	execute(t, m, "refresh "+Preset)
	initial := m.Snapshot()
	execute(t, m, "refresh "+Preset)
	if initial != m.Snapshot() {
		t.Fatal("304 replaced policy")
	}
	if err := m.store.Write(t.Context(), func(tx *sql.Tx) error {
		var entries, revision int
		if err := tx.QueryRow("SELECT entries,active_revision FROM update_history WHERE outcome='not modified'").Scan(&entries, &revision); err != nil {
			return err
		}
		if entries != 1 || revision != 1 {
			t.Errorf("304 entries=%d revision=%d", entries, revision)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- m.refresh(t.Context(), Preset, "") }()
	<-started
	execute(t, m, "remove "+Preset)
	close(release)
	if err = <-done; err == nil {
		t.Fatal("published stale result")
	}
	m, err = New(t.Context(), base.store, c, false)
	if err != nil || len(m.Sources()) != 0 {
		t.Fatalf("preset resurrected: %v", err)
	}
}

func TestFetchRestrictions(t *testing.T) {
	m := testManager(t)
	for _, ip := range []string{"127.0.0.1", "169.254.169.254", "::1", "fc00::1", "::ffff:10.99.0.1", "100.64.0.1", "64:ff9b::a00:1", "192.0.2.1"} {
		if publicIP(netip.MustParseAddr(ip)) {
			t.Errorf("accepted %s", ip)
		}
	}
	for _, loc := range []string{"file:../list", "file:/tmp/list", "http://example.com", "https://u:p@example.com", "https://example.com:123", "https://example.com/?token=a", "https://127.0.0.1"} {
		if err := m.config.validateSource(loc, "domains"); err == nil {
			t.Errorf("accepted %s", loc)
		}
	}
	outside := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(outside, []byte("outside.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(m.config.ImportDir, "outside")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.fetch(t.Context(), Source{location: "file:outside", Format: "domains"}); err == nil {
		t.Fatal("escaped import dir")
	}
}

func TestLiveSocket(t *testing.T) {
	m := testManager(t)
	path := filepath.Join(m.config.ImportDir, "db")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- m.Serve(ctx, l) }()
	if info, err := os.Stat(path + ".sock"); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("socket mode %v %v", info, err)
	}
	var wg sync.WaitGroup
	for i := range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := Call(ctx, path, []string{"deny", fmt.Sprintf("%d.test", i), "exact"}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if len(m.Snapshot().rules) != 5 {
		t.Fatal("lost edit")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("socket shutdown timed out")
	}
	if _, err := os.Stat(path + ".sock"); !os.IsNotExist(err) {
		t.Fatal("socket leaked")
	}
}

// Exercise publication while the old snapshot is still held by readers.
func BenchmarkReplace(b *testing.B) {
	m := testManager(b)
	var data strings.Builder
	for i := range 100000 {
		fmt.Fprintf(&data, "ad%d.example.test\n", i)
	}
	writeList(b, m, data.String())
	execute(b, m, "add test wildcard file:feed")
	execute(b, m, "refresh test")
	execute(b, m, "enable test")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		previous := m.Snapshot()
		writeList(b, m, fmt.Sprintf("# revision %d\n", i)+data.String())
		execute(b, m, "refresh test")
		if previous.Match("ad1.example.test", true, 0).Action != "deny" {
			b.Fatal("old index invalid")
		}
	}
}

func TestWorkerAndManualRefresh(t *testing.T) {
	m := testManager(t)
	m.config.SeedPresets = []string{Preset}
	m, err := New(t.Context(), m.store, m.config, false)
	if err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	m.client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
		if requests.Add(1) == 1 {
			close(started)
		}
		select {
		case <-release:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ads.example\n"))}, nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); m.Run(ctx, time.Hour) }()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("did not check due list on start")
	}
	time.AfterFunc(100*time.Millisecond, func() { close(release) })
	execute(t, m, "refresh "+Preset)
	if requests.Load() != 1 || m.Snapshot().Match("ads.example", true, 0).Action != "deny" {
		t.Fatal("failed to coalesce refresh")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("worker did not stop")
	}
}

func TestAggregateListMetrics(t *testing.T) {
	m := testManager(t)
	writeList(t, m, "a.test\nb.test\n")
	execute(t, m, "add first domains file:feed")
	execute(t, m, "refresh first")
	if got := m.Metrics(); got.Active != 0 || got.Entries != 0 {
		t.Fatalf("disabled: %+v", got)
	}
	execute(t, m, "enable first")
	writeList(t, m, "malformed\n")
	if err := m.refresh(t.Context(), "first", ""); err == nil {
		t.Fatal("malformed feed accepted")
	}
	if got := m.Metrics(); got.Active != 1 || got.Entries != 2 || got.Failed != 1 || got.Age < 0 {
		t.Fatalf("active list did not survive update failure: %+v", got)
	}
}

func TestOverlappingListAttribution(t *testing.T) {
	m := testManager(t)
	for _, id := range []string{"third", "first", "second"} {
		writeList(t, m, "shared.test\n"+id+".test\n")
		execute(t, m, "add "+id+" wildcard file:feed")
		execute(t, m, "refresh "+id)
		execute(t, m, "enable "+id)
	}
	snapshot := m.Snapshot()
	execute(t, m, "remove second")
	if got := snapshot.Match("x.shared.test", true, 0).Sources; !slices.Equal(got, []string{"first", "second", "third"}) {
		t.Fatalf("changed attribution or order: %v", got)
	}
	if got := m.Snapshot().Match("shared.test", true, 0).Sources; !slices.Equal(got, []string{"first", "third"}) {
		t.Fatalf("stale memberships: %v", got)
	}
	if got := snapshot.Match("third.test", true, 0).Sources; !slices.Equal(got, []string{"third"}) {
		t.Fatalf("shared membership mutated: %v", got)
	}
}
