package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/sys/unix"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
	"github.com/dryaf/dnsfilter/lib"
)

func doctorCommand(out io.Writer, file string, wg, asJSON, probe bool) error {
	if file == "" {
		file = "/etc/dnsfilter.yml"
	}
	r := diagnose(file, wg, probe)
	r.Sort()
	if asJSON {
		if err := json.NewEncoder(out).Encode(r); err != nil {
			return err
		}
	} else {
		for _, f := range r.Findings {
			_, _ = fmt.Fprintf(out, "%-8s  %s  [%s]  %s\n", f.Severity, f.Capability, f.Code, f.Consequence)
			if f.Severity != lib.Healthy && f.Severity != lib.Disabled {
				_, _ = fmt.Fprintf(out, "          %s %s\n", f.Action, f.Verify)
			}
		}
	}
	if r.Findings[0].Severity == lib.Critical {
		return errors.New("critical gateway findings")
	}
	return nil
}

func serviceStatus(r *lib.Report, now time.Time) {
	state, message := lib.Unknown, "No systemd unit status available here."
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		output, _ := exec.CommandContext(ctx, "systemctl", "is-active", "dns-filter.service").Output()
		switch strings.TrimSpace(string(output)) {
		case "active":
			state, message = lib.Healthy, "The systemd unit is active."
		case "failed", "inactive", "deactivating":
			state, message = lib.Critical, "The DNS service is stopped."
		}
	}
	r.Add(now, "service.state", state, "Service", message, "Check systemctl status dns-filter or the container logs.", "Run -doctor -probe.")
}

func diagnose(file string, wg, probe bool) lib.Report {
	var r lib.Report
	now := time.Now()
	serviceStatus(&r, now)
	cfg, err := checkedConfig(file, "")
	if err != nil {
		r.Add(now, "config.read", lib.Critical, "Configuration", "Cannot read or validate the service configuration.", "Check permissions and run -checkSetup with the selected file.", "Repeat -doctor.")
		return r
	}
	r.Add(now, "config.read", lib.Healthy, "Configuration", "Configuration is valid.", "Keep a private copy.", "Run -checkSetup.")
	if wg {
		addresses, err := gatewayAddresses(true)
		if err == nil {
			// Admin credentials are checked separately, including when wg0 is down.
			network := *cfg
			admin := network.Dashboard.Admin
			if admin.Enabled && !slices.Contains(addresses, netip.MustParseAddrPort(admin.ListenAddr).Addr()) {
				err = errors.New("admin address missing")
			}
			network.Dashboard.Admin.Enabled = false
			_, setupErr := network.CheckSetup(lib.SetupChecks{WireGuard: true, Gateway: true, Addresses: addresses})
			err = errors.Join(err, setupErr)
		}
		state, message := lib.Healthy, "Tunnel addresses and DNS access agree."
		if err != nil {
			state, message = lib.Critical, "wg0 is unavailable or incompatible with the configured listeners or peers."
		}
		r.Add(now, "network.wg0", state, "WireGuard", message, "Check ip address show wg0 and allowed_clients.", "Run -checkGateway -wg.")
	}
	r.AdminFiles(now, cfg.Dashboard.Admin)
	// Include any new resolver evidence from these probes in this report.
	probePaths(&r, cfg.ListenAddr, probe)
	live := runtimeFindings(cfg.MetricsAddr)
	if len(live) == 0 {
		r.Add(now, "runtime.read", lib.Unknown, "Runtime", "No local runtime sample. Resolver health and recent failures are unknown.", "Check the service and loopback metrics listener.", "Repeat -doctor while running.")
	} else {
		r.MergeRuntime(now, live)
	}
	savedPolicy(&r, now, cfg, len(live) == 0)
	return r
}

func savedPolicy(r *lib.Report, now time.Time, cfg *lib.Config, offline bool) {
	path := cfg.Database.Path
	state, message := lib.Healthy, "Policy compiled on a private copy."
	const verify = "Run -checkDatabase and -checkPolicy as the service user."
	switch {
	case !cfg.Database.Enabled:
		state, message = lib.Disabled, "Persistent storage is off."
	case hasUncleanJournal(path):
		state, message = lib.Critical, "An unfinished SQLite journal needs inspection. Preserve all database files before recovery."
	case unix.Access(filepath.Dir(path), unix.W_OK|unix.X_OK) != nil || unix.Access(path, unix.R_OK|unix.W_OK) != nil:
		state, message = lib.Critical, "The database is missing or inaccessible. Policy writes may fail."
	default:
		if offline {
			if disk, err := storage.DiskUsage(path); err == nil {
				r.Space(now, disk)
			} else {
				r.Add(now, "storage.space", lib.Unknown, "SQLite", "No disk sample available.", "Check permissions on the database volume.", "Run -checkDatabase.")
			}
		}
		err := inspectPolicy(cfg, func(s []policy.Source) {
			if offline {
				r.Lists(now, cfg, s)
			}
		})
		if errors.Is(err, policy.ErrDefaultLists) {
			r.MissingDefault(now)
			return
		}
		if err != nil {
			state, message = lib.Critical, "The private policy check failed. Startup or an upgrade may fail."
		}
	}
	r.Add(now, "storage.policy", state, "Saved policy", message, "Check storage space, schema and permissions. Preserve the current files.", verify)
}

// Opening an orphaned WAL can create a shared-memory file even in SQLite
// read-only mode. Leave this state untouched for explicit recovery.
func hasUncleanJournal(path string) bool {
	_, journal := os.Lstat(path + "-journal")
	_, wal := os.Lstat(path + "-wal")
	_, shm := os.Lstat(path + "-shm")
	return journal == nil || (wal == nil && shm != nil)
}

// Only contact an explicitly configured numeric loopback address. Never
// follow redirects or use proxy settings for the private runtime sample.
func runtimeFindings(address string) []lib.Finding {
	addr, err := netip.ParseAddrPort(address)
	if err != nil || !addr.Addr().IsLoopback() {
		return nil
	}
	client := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+addr.String()+"/diagnostics", nil)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = resp.Body.Close() }()
	var report lib.Report
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(&report) != nil || report.Version != 1 {
		return nil
	}
	for _, f := range report.Findings {
		if !slices.Contains([]string{lib.Healthy, lib.Critical, lib.Warning, lib.Unknown, lib.Disabled}, f.Severity) || f.Observed <= 0 || time.Since(time.Unix(f.Observed, 0)).Abs() > time.Minute {
			return nil
		}
		if strings.IndexFunc(f.Code+f.Severity+f.Capability+f.Consequence+f.Action+f.Verify, unicode.IsControl) >= 0 {
			return nil
		}
	}
	return report.Findings
}

func probePaths(r *lib.Report, address string, probe bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, network := range []string{"udp", "tcp"} {
		state, msg := lib.Unknown, "Live DNS probe skipped."
		if probe {
			state, msg = lib.Healthy, "Root NS lookup succeeded."
			if err := lib.ProbeTransport(ctx, network, address); err != nil {
				state, msg = lib.Critical, "Local DNS probe failed on this transport."
			}
		}
		r.Add(time.Now(), "dns."+network, state, strings.ToUpper(network)+" DNS", msg, "Check the service, listener and upstream connectivity.", "Run -doctor -probe and test from a peer.")
	}
}
