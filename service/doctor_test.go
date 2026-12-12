package main

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dryaf/dnsfilter/internal/storage"
	"github.com/dryaf/dnsfilter/lib"
)

func TestDoctorOffline(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "config.yml")
	path := filepath.Join(dir, "state.db")
	cfg := "listen_addr: 127.0.0.1:5353\nresolver_unfiltered: {addr: '1.1.1.1:53', protocol: udp}\nwhitelist: [secret.example]\ndatabase:\n  enabled: true\n  path: " + path + "\n"
	if err := os.WriteFile(file, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if doctorCommand(&out, file, false, true, false) == nil {
		t.Fatal("missing database")
	}
	if strings.Contains(out.String(), "secret") || strings.Contains(out.String(), path) {
		t.Fatal(out.String())
	}
	var report lib.Report
	if err := json.Unmarshal(out.Bytes(), &report); err != nil || report.Version != 1 || report.Findings[0].Severity != lib.Critical {
		t.Fatal(err, out.String())
	}
	checkReport(t, report)
	out.Reset()
	if doctorCommand(&out, file, false, false, false) == nil || !strings.Contains(out.String(), "storage.policy") {
		t.Fatal("missing human-readable storage failure")
	}
	files, _ := os.ReadDir(dir)
	if len(files) != 1 {
		t.Fatal(files)
	}
}

func checkReport(t *testing.T, report lib.Report) {
	t.Helper()
	for _, f := range report.Findings {
		if f.Code == "" || f.Action == "" || f.Observed == 0 || f.Capability == "" || f.Verify == "" || f.Consequence == "" {
			t.Error(f)
		}
		if strings.HasPrefix(f.Code, "dns.") && f.Severity != lib.Unknown {
			t.Fatal(f)
		}
	}
}

func TestDoctorFlags(t *testing.T) {
	for _, args := range [][]string{{"-doctor", "-offline"}, {"-probe"}, {"-json"}, {"-doctor", "-admin", "list"}} {
		if err := runMain(args); err == nil {
			t.Error(args)
		}
	}
}

func TestDoctorRejectsRedirect(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/diagnostics" {
			t.Error("redirect followed")
		}
		http.Redirect(w, r, "/other", http.StatusFound)
	}))
	defer s.Close()
	if runtimeFindings(s.Listener.Addr().String()) != nil || runtimeFindings("192.0.2.1:80") != nil {
		t.Fatal("untrusted response")
	}
}

func TestDoctorSavedState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	path := filepath.Join(dir, "db")
	store, err := storage.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := &lib.Config{Database: lib.DatabaseConfig{Enabled: true, Path: path}}
	var r lib.Report
	before, err := fs.ReadFile(os.DirFS(dir), "db")
	if err != nil {
		t.Fatal(err)
	}
	savedPolicy(&r, time.Now(), cfg, true)
	if len(r.Findings) < 3 || r.Findings[0].Code != "storage.space" || r.Findings[len(r.Findings)-1].Severity != lib.Healthy {
		t.Fatal(r)
	}
	after, err := fs.ReadFile(os.DirFS(dir), "db")
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("modified saved state")
	}
	if err = os.WriteFile(path+"-wal", []byte("interrupted"), 0600); err != nil {
		t.Fatal(err)
	}
	savedPolicy(&r, time.Now(), cfg, true)
	if _, err = os.Stat(path + "-shm"); !os.IsNotExist(err) || r.Findings[len(r.Findings)-1].Severity != lib.Critical {
		t.Fatal(r)
	}
}
