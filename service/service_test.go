package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/kardianos/service"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
	"github.com/dryaf/dnsfilter/lib"
)

type mockFilter struct{ runFunc func(context.Context) error }

func (m *mockFilter) RunContext(ctx context.Context) error { return m.runFunc(ctx) }

type mockService struct{ runFunc func() error }

func (m *mockService) Run() error {
	if m.runFunc != nil {
		return m.runFunc()
	}
	return nil
}
func (m *mockService) Start() error                    { return nil }
func (m *mockService) Stop() error                     { return nil }
func (m *mockService) Restart() error                  { return nil }
func (m *mockService) Install() error                  { return nil }
func (m *mockService) Uninstall() error                { return nil }
func (m *mockService) Status() (service.Status, error) { return service.StatusUnknown, nil }
func (m *mockService) String() string                  { return "mockService" }
func (m *mockService) Platform() string                { return "mock" }
func (m *mockService) Logger(chan<- error) (service.Logger, error) {
	return nil, errors.New("not implemented")
}
func (m *mockService) SystemLogger(chan<- error) (service.Logger, error) {
	return nil, errors.New("not implemented")
}

func setupTestMain(t *testing.T) {
	t.Helper()
	originalServiceNew, originalServiceControl, originalNewFilter := serviceNew, serviceControl, newFilter
	t.Cleanup(func() {
		serviceNew, serviceControl, newFilter = originalServiceNew, originalServiceControl, originalNewFilter
	})
}

func TestRunMain(t *testing.T) {
	t.Run("runs service synchronously", func(t *testing.T) {
		setupTestMain(t)
		called := false
		serviceNew = func(service.Interface, *service.Config) (service.Service, error) {
			return &mockService{runFunc: func() error { called = true; return nil }}, nil
		}
		if err := runMain([]string{"-configFile", "test.yml"}); err != nil {
			t.Fatal(err)
		}
		if !called {
			t.Fatal("service.Run was not called")
		}
	})
	t.Run("install needs no runtime configuration", func(t *testing.T) {
		setupTestMain(t)
		serviceNew = func(service.Interface, *service.Config) (service.Service, error) { return &mockService{}, nil }
		called := false
		serviceControl = func(_ service.Service, action string) error {
			called = true
			if action != "install" {
				t.Errorf("action=%s", action)
			}
			return nil
		}
		newFilter = func(string, string) (lib.Proxy, error) {
			t.Error("install initialized DNS")
			return nil, errors.New("unexpected call")
		}
		if err := runMain([]string{"-service", "install"}); err != nil {
			t.Fatal(err)
		}
		if !called {
			t.Fatal("service.Control was not called")
		}
	})
	t.Run("WireGuard dependencies do not leak between invocations", func(t *testing.T) {
		setupTestMain(t)
		want := 3
		serviceNew = func(_ service.Interface, config *service.Config) (service.Service, error) {
			if len(config.Dependencies) != want {
				t.Errorf("dependencies=%v, want %d", config.Dependencies, want)
			}
			if want == 3 && len(config.Dependencies) == 3 && config.Dependencies[2] != "Requires=wg-quick@wg0.service" {
				t.Error("missing WireGuard dependency")
			}
			return &mockService{}, nil
		}
		if err := runMain([]string{"-wg"}); err != nil {
			t.Fatal(err)
		}
		want = 1
		if err := runMain(nil); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRunMainErrorsAndHelp(t *testing.T) {
	t.Run("service construction error", func(t *testing.T) {
		setupTestMain(t)
		want := errors.New("service construction failed")
		serviceNew = func(service.Interface, *service.Config) (service.Service, error) { return nil, want }
		if err := runMain(nil); !errors.Is(err, want) {
			t.Fatalf("error=%v, want %v", err, want)
		}
	})
	t.Run("service control error", func(t *testing.T) {
		setupTestMain(t)
		want := errors.New("service control failed")
		serviceNew = func(service.Interface, *service.Config) (service.Service, error) { return &mockService{}, nil }
		serviceControl = func(service.Service, string) error { return want }
		if err := runMain([]string{"-service", "start"}); !errors.Is(err, want) {
			t.Fatalf("error=%v, want %v", err, want)
		}
	})
	t.Run("invalid flag returns an error", func(t *testing.T) {
		if err := runMain([]string{"-unknown"}); err == nil {
			t.Fatal("expected a flag error")
		}
	})
	t.Run("help exits successfully", func(t *testing.T) {
		if err := runMain([]string{"-h"}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestRunMainPropagatesDNSErrors(t *testing.T) {
	for _, duringStartup := range []bool{true, false} {
		name := "listener failure"
		if duringStartup {
			name = "invalid configuration"
		}
		t.Run(name, func(t *testing.T) {
			setupTestMain(t)
			want := errors.New(name)
			newFilter = func(string, string) (lib.Proxy, error) {
				if duringStartup {
					return nil, want
				}
				return &mockFilter{runFunc: func(context.Context) error { return want }}, nil
			}
			serviceNew = func(p service.Interface, config *service.Config) (service.Service, error) {
				return &mockService{runFunc: func() error {
					if err := p.Start(nil); err != nil {
						return err
					}
					config.Option["RunWait"].(func())()
					return p.Stop(nil)
				}}, nil
			}
			done := make(chan error, 1)
			go func() { done <- runMain([]string{"-configFile", "test.yml"}) }()
			select {
			case err := <-done:
				if !errors.Is(err, want) {
					t.Fatalf("error=%v, want %v", err, want)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("DNS failure did not terminate the service")
			}
		})
	}
}

func TestProgramStopCancelsAndWaits(t *testing.T) {
	setupTestMain(t)
	started, stopped := make(chan struct{}), make(chan struct{})
	newFilter = func(string, string) (lib.Proxy, error) {
		return &mockFilter{runFunc: func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			close(stopped)
			return nil
		}}, nil
	}
	p := &program{}
	if err := p.Start(nil); err != nil {
		t.Fatal(err)
	}
	<-started
	if err := p.Stop(nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	default:
		t.Fatal("Stop returned before DNS shut down")
	}
}

func TestProgramUnexpectedExitIsFailure(t *testing.T) {
	setupTestMain(t)
	newFilter = func(string, string) (lib.Proxy, error) {
		return &mockFilter{runFunc: func(context.Context) error { return nil }}, nil
	}
	p := &program{}
	if err := p.Start(nil); err != nil {
		t.Fatal(err)
	}
	p.wait()
	if err := p.Stop(nil); err == nil {
		t.Fatal("unexpected DNS exit must fail the service")
	}
}

func TestConfigurationCheckDoesNotStartService(t *testing.T) {
	setupTestMain(t)
	serviceNew = func(service.Interface, *service.Config) (service.Service, error) {
		t.Fatal("configuration check constructed a service")
		return nil, nil
	}
	newFilter = func(string, string) (lib.Proxy, error) {
		t.Fatal("configuration check initialized listeners or a cache")
		return nil, nil
	}
	for _, tc := range []struct {
		name, config string
		wantError    bool
	}{
		{"valid", "listen_addr: 127.0.0.1:53\nresolver_unfiltered:\n  addr: 127.0.0.1:853\n", false},
		{"missing resolver", "listen_addr: 127.0.0.1:53\n", true},
		{"malformed YAML", "listen_addr: [\n", true},
		{"duplicate setting", "listen_addr: 127.0.0.1:53\nlisten_addr: 127.0.0.1:54\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yml")
			if err := os.WriteFile(path, []byte(tc.config), 0600); err != nil {
				t.Fatal(err)
			}
			if err := runMain([]string{"-checkConfig", "-configFile", path}); (err != nil) != tc.wantError {
				t.Fatalf("checkConfig error=%v, wantError=%v", err, tc.wantError)
			}
		})
	}
	if err := runMain([]string{"-checkConfig", "-service", "restart"}); err == nil {
		t.Fatal("accepted conflicting validation and service control")
	}
}

func TestDatabaseCLI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "test.db")
	config := filepath.Join(dir, "config.yml")
	backup := filepath.Join(dir, "snapshot")
	base := "listen_addr: 127.0.0.1:0\nresolver_unfiltered: {addr: '127.0.0.1:853'}\n"
	run := func(args ...string) error { return runMain(append([]string{"-configFile", config}, args...)) }
	if err := os.WriteFile(config, []byte(base), 0600); err != nil {
		t.Fatal(err)
	}
	if run("-checkDatabase") == nil {
		t.Fatal("accepted disabled database")
	}
	if err := os.WriteFile(config, []byte(base+"database:\n  enabled: true\n  path: "+path+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"-checkConfig", "-checkDatabase"} {
		if err := run(flag); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"-checkDatabase", "-checkConfig"}, {"-backupDatabase", backup, "-restoreDatabase", backup}, {"-backupDatabase", "relative.db"}, {"-backupDatabase", path + "-wal"}, {"-restoreDatabase", path}} {
		if run(args...) == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("validation created state")
	}
	s, err := storage.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	if err = run("-backupDatabase", backup); err != nil {
		t.Fatal(err)
	}
	if err = run("-checkDatabase"); err != nil {
		t.Fatal(err)
	}
	if err = run("-restoreDatabase", backup); err != nil {
		t.Fatal(err)
	}
	if err = run("-checkDatabase"); err != nil {
		t.Fatal(err)
	}
}

func TestOfflinePolicyCLI(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yml")
	path := filepath.Join(dir, "state", "dns.db")
	cfg := "listen_addr: 127.0.0.1:0\nresolver_unfiltered: {addr: '127.0.0.1:53'}\ndatabase: {enabled: true, path: " + path + "}\nblocklists: {import_dir: " + dir + "}\n"
	if err := os.WriteFile(file, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "feed"), []byte("example.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) error {
		return runMain(append([]string{"-configFile", file, "-offline", "-admin"}, args...))
	}
	for _, cmd := range [][]string{{"add", "test", "domains", "file:feed"}, {"refresh", "test"}, {"enable", "test"}, {"check", "example.test"}, {"list"}, {"deny", "b.test", "suffix", "1h"}, {"rules"}, {"revoke", "b.test", "suffix"}} {
		if err := run(cmd...); err != nil {
			t.Fatalf("%v: %v", cmd, err)
		}
	}
	db, err := storage.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err = run("list"); err == nil {
		t.Fatal("offline access during live operation")
	}
}

func TestProfileCLI(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "gateway.yml")
	db := filepath.Join(dir, "state", "dns.db")
	draft := filepath.Join(dir, "profiles.yml")
	cfg := "listen_addr: 127.0.0.1:0\nresolver_unfiltered: {addr: '127.0.0.1:53'}\ndatabase: {enabled: true, path: " + db + "}\nprofiles: {enabled: true}\n"
	if err := os.WriteFile(file, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runMain([]string{"-checkConfig", "-configFile", file}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatal("preflight accessed SQLite")
	}
	run := func(args ...string) error {
		return runMain(append([]string{"-configFile", file, "-offline", "-admin"}, args...))
	}
	if err := run("profile-preview", draft); err == nil {
		t.Fatal("missing input accepted")
	}
	if err := os.WriteFile(draft, make([]byte, policy.MaxProfileBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run("profile-preview", draft); err == nil {
		t.Fatal("oversized input accepted")
	}
	raw := "profiles: [{id: work, primary: unfiltered}]\nassignments: [{profile: work, cidr: 10.0.0.1/32}]\n"
	if err := os.WriteFile(draft, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run("profile-preview", draft); err != nil {
		t.Fatal(err)
	}
	verifyOfflineProfiles(t, file, raw, run, draft)
}

func verifyOfflineProfiles(t *testing.T, file, raw string, run func(...string) error, draft string) {
	t.Helper()
	cfg, err := lib.ConfigFromFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err = cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	store, err := storage.Open(t.Context(), cfg.Database.Path)
	if err != nil {
		t.Fatal(err)
	}
	m, err := policy.NewWithProfiles(t.Context(), store, cfg.Blocklists, false, cfg.ProfileOptions())
	if err != nil {
		t.Fatal(err)
	}
	preview, err := m.PreviewProfiles(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	args := []string{"profile-apply", draft, strconv.FormatInt(preview.Revision, 10), preview.Checksum}
	if err = run(args...); err != nil {
		t.Fatal(err)
	}
	if err = run(args...); err == nil {
		t.Fatal("stale command accepted")
	}
	if err = run("profiles"); err != nil {
		t.Fatal(err)
	}
}

func TestOfflineListGuardAndPolicyCheck(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "gateway.db")
	file := filepath.Join(dir, "gateway.yml")
	cfg := "listen_addr: 127.0.0.1:0\nresolver_unfiltered: {addr: '127.0.0.1:53'}\ndatabase: {enabled: true, path: " + path + "}\nfilter_ads: true\nblocklists: {mode: local, import_dir: " + dir + "}\n"
	if err := os.WriteFile(file, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "feed"), []byte("blocked.test\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) error { return runMain(append([]string{"-configFile", file}, args...)) }
	if err := run("-checkConfig"); err != nil {
		t.Fatal(err)
	}
	if err := run("-checkPolicy"); !errors.Is(err, policy.ErrDefaultLists) {
		t.Fatal("preflight missed invalid policy", err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatal("preflight created state")
	}
	for _, args := range [][]string{{"-recoverLists", "-admin", "list"}, {"-offline", "-recoverLists", "-admin", "deny", "x.test", "exact"}, {"-offline", "-admin", "list"}, {"-checkConfig", "-checkPolicy"}} {
		if err := run(args...); err == nil {
			t.Fatal("accepted", args)
		}
	}
	for _, cmd := range [][]string{{"add", "base", "domains", "file:feed"}, {"refresh", "base"}, {"enable", "base"}} {
		if err := run(append([]string{"-offline", "-recoverLists", "-admin"}, cmd...)...); err != nil {
			t.Fatal(cmd, err)
		}
	}
	for _, verb := range []string{"enable-profiles", "disable", "remove"} {
		if err := run("-offline", "-admin", verb, "base"); !errors.Is(err, policy.ErrDefaultLists) {
			t.Fatal("expected guard", verb, err)
		}
	}
	if err := run("-offline", "-recoverLists", "-admin", "disable", "base"); err == nil {
		t.Fatal("repair allowed on healthy state")
	}
	verifyPolicyCopy(t, path, run)
	verifyLivePolicyCheck(t, path, run)
}

func verifyPolicyCopy(t *testing.T, path string, run func(...string) error) {
	t.Helper()
	before, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		t.Fatal(err)
	}
	if err = run("-checkPolicy"); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(filepath.Clean(path))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("preflight modified the database", err)
	}
}

func verifyLivePolicyCheck(t *testing.T, path string, run func(...string) error) {
	t.Helper()
	db, err := storage.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	m, err := policy.New(t.Context(), db, policy.Defaults(), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = m.Execute(t.Context(), []string{"enable-profiles", "base"}); err != nil {
		t.Fatal(err)
	}
	if err = run("-checkPolicy"); !errors.Is(err, policy.ErrDefaultLists) {
		t.Fatal("missed committed WAL change", err)
	}
}
