// Command dnsfilter serves DNS and manages the gateway policy.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"github.com/kardianos/service"

	"github.com/dryaf/dnsfilter/internal/password"
	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
	"github.com/dryaf/dnsfilter/lib"
)

var (
	// These are function variables to allow for mocking in tests.
	serviceNew     = service.New
	serviceControl = service.Control

	// newFilter creates the filter instance. It's a variable for mocking.
	newFilter = func(configFile, listenAddr string) (lib.Proxy, error) {
		return lib.NewDNSFilter(configFile, listenAddr)
	}
)

var serviceConfig = &service.Config{
	Name:        "dns-filter",
	DisplayName: "dns-filter",
	Description: "This is a DNS-Server that filters malware, porn and ads.",
	UserName:    "dnsfilter",
	Arguments:   []string{"-configFile", "/etc/dnsfilter.yml"},
}

func main() {
	// main is the untestable entry point. All logic is in runMain.
	if err := runMain(os.Args[1:]); err != nil {
		slog.Error("fatal error", "err", err)
		os.Exit(1)
	}
}

// runMain contains the core logic of the main function and is testable.
func runMain(args []string) error {
	flags := flag.NewFlagSet("dnsfilter", flag.ContinueOnError)
	configFile := flags.String("configFile", "", "Provide a yaml file.")
	listenAddr := flags.String("listenAddress", "", "sample: 127.0.0.1:5300, this overrides the one in the config")
	svcFlag := flags.String("service", "", "Control the system service.")
	wgFlag := flags.Bool("wg", false, "Check WireGuard access during setup or require wg-quick@wg0.service during installation")
	hashPassword := flags.Bool("hashPassword", false, "Generate an Argon2id admin hash from one password on stdin.")
	doctor := flags.Bool("doctor", false, "Inspect configuration, policy and available runtime evidence without changing the gateway.")
	asJSON := flags.Bool("json", false, "Print a versioned -doctor report as JSON.")
	probe := flags.Bool("probe", false, "Also send bounded UDP and TCP DNS probes with -doctor.")
	checkConfig := flags.Bool("checkConfig", false, "Validate configuration without starting listeners; print the listen address as JSON.")
	checkPolicy := flags.Bool("checkPolicy", false, "Validate configuration and persisted filtering policy on a private temporary copy.")
	checkSetup := flags.Bool("checkSetup", false, "Review configuration and access locally, without reading gateway files.")
	checkGateway := flags.Bool("checkGateway", false, "Check local interface addresses, admin files and a private copy of stored policy.")
	peer := flags.String("peer", "", "Check one source IP with -checkSetup or -checkGateway.")
	localDNS := flags.Bool("localDNS", false, "Check compatibility with system DNS at 127.0.0.1:53 during setup.")
	checkDNS := flags.String("checkDNS", "", "Check UDP and TCP DNS at this local address and exit.")
	admin := flags.String("admin", "", "Local command: profiles, profile-preview FILE, profile-apply FILE REVISION SHA256, statistics, observations, purge-observations, list, export, add, refresh, enable, enable-profiles, disable, remove, rollback, check, rules, allow, deny, revoke. Put flags before the command.")
	offline := flags.Bool("offline", false, "Run -admin with exclusive database ownership while stopped.")
	recoverLists := flags.Bool("recoverLists", false, "Repair missing default lists with -offline -admin list, add, refresh, enable or disable.")
	checkDB := flags.Bool("checkDatabase", false, "Check database compatibility and free space without migrating.")
	backup := flags.String("backupDatabase", "", "Back up the stopped service's database to a new absolute path.")
	restore := flags.String("restoreDatabase", "", "Restore the stopped service's database from an absolute backup path.")

	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	actions := 0
	for _, selected := range []bool{*doctor, *hashPassword, *admin != "", *checkConfig, *checkPolicy, *checkSetup, *checkGateway, *checkDNS != "", *svcFlag != "", *checkDB, *backup != "", *restore != ""} {
		if selected {
			actions++
		}
	}
	if actions > 1 {
		return errors.New("choose only one check, database operation or service control action")
	}
	if !*checkSetup && !*checkGateway && (*peer != "" || *localDNS) {
		return errors.New("-peer and -localDNS require -checkSetup or -checkGateway")
	}
	if *recoverLists && !*offline {
		return errors.New("-recoverLists requires -offline -admin")
	}
	if !*doctor && (*asJSON || *probe) {
		return errors.New("-probe and -json require -doctor")
	}
	if *doctor {
		if flags.NArg() != 0 || *offline || *listenAddr != "" {
			return errors.New("use -doctor with -configFile and optional -wg, -json or -probe")
		}
		return doctorCommand(os.Stdout, *configFile, *wgFlag, *asJSON, *probe)
	}
	if *admin != "" {
		return adminCommand(*configFile, *offline, *recoverLists, append([]string{*admin}, flags.Args()...))
	}
	if *offline {
		return errors.New("-offline requires -admin")
	}
	if *hashPassword {
		hash, err := password.Generate(os.Stdin)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, hash)
		return err
	}
	if *checkDB || *backup != "" || *restore != "" {
		return databaseCommand(*configFile, *backup, *restore)
	}
	if *checkSetup || *checkGateway {
		if flags.NArg() != 0 {
			return errors.New("unexpected setup arguments. Supply the YAML file with -configFile")
		}
		return reviewSetup(os.Stdout, *configFile, *listenAddr, lib.SetupChecks{
			WireGuard: *wgFlag, LocalDNS: *localDNS, Peer: *peer, Gateway: *checkGateway,
		})
	}
	if *checkConfig || *checkPolicy {
		return checkConfigFile(*configFile, *listenAddr, *checkPolicy)
	}
	if *checkDNS != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return lib.CheckDNS(ctx, *checkDNS)
	}

	return runService(*configFile, *listenAddr, *svcFlag, *wgFlag)
}

func runService(configFile, listenAddr, action string, wg bool) error {
	config := *serviceConfig
	if wg {
		config.Dependencies = []string{"After=network-online.target", "After=wg-quick@wg0.service", "Requires=wg-quick@wg0.service"}
	} else {
		config.Dependencies = []string{"After=network-online.target"}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	prg := &program{
		configFile: configFile,
		listenAddr: listenAddr,
		ctx:        ctx,
	}
	// Linux service backends normally wait only for a signal. Also wake them
	// when DNS stops, so Stop can return its error to main and the supervisor.
	config.Option = service.KeyValue{"RunWait": prg.wait}
	s, err := serviceNew(prg, &config)
	if err != nil {
		return err
	}

	if len(action) != 0 {
		err := serviceControl(s, action)
		if err != nil {
			return err
		}
		// Successfully controlled the service, so we can exit.
		return nil
	}

	return s.Run()
}

func checkConfigFile(configFile, listenAddr string, checkPolicy bool) error {
	validated, err := checkedConfig(configFile, listenAddr)
	if err != nil {
		return err
	}
	result := map[string]string{"listen_addr": validated.ListenAddr}
	if validated.Database.Enabled {
		if checkPolicy {
			if err := preflightPolicy(validated); err != nil {
				return err
			}
		}
		result["database_path"] = validated.Database.Path
	}
	if validated.Dashboard.Enabled {
		result["dashboard_addr"] = validated.Dashboard.ListenAddr
		if validated.Dashboard.Admin.Enabled {
			result["admin_addr"] = validated.Dashboard.Admin.ListenAddr
		}
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func databaseCommand(configFile, backup, restore string) error {
	cfg, err := lib.ConfigFromFile(configFile)
	if err != nil {
		return err
	}
	if err = cfg.Validate(); err != nil {
		return err
	}
	if !cfg.Database.Enabled {
		return errors.New("database is disabled")
	}
	path := cfg.Database.Path
	reserved := []string{path, path + ".sock", path + ".lock", path + "-wal", path + "-shm", path + "-journal"}
	for _, file := range []string{backup, restore} {
		if file != "" && (!filepath.IsAbs(file) || filepath.Clean(file) != file || slices.Contains(reserved, file)) {
			return errors.New("choose an absolute backup path distinct from the database")
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch {
	case backup != "":
		return storage.Backup(ctx, path, backup)
	case restore != "":
		previous, err := storage.Restore(ctx, path, restore)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"preserved_database": previous})
	default:
		return storage.Check(ctx, path)
	}
}

type program struct {
	configFile string
	listenAddr string
	ctx        context.Context
	cancel     context.CancelFunc
	done       chan struct{}
	runErr     error
}

func (p *program) Start(s service.Service) error {
	filter, err := newFilter(p.configFile, p.listenAddr)
	if err != nil {
		return err
	}
	parent := p.ctx
	if parent == nil {
		parent = context.Background()
	}
	p.ctx, p.cancel = context.WithCancel(parent)
	p.done = make(chan struct{})
	go func() {
		p.runErr = filter.RunContext(p.ctx)
		if p.runErr == nil && p.ctx.Err() == nil {
			p.runErr = errors.New("DNS filter stopped unexpectedly")
		}
		close(p.done)
	}()
	return nil
}

func (p *program) wait() {
	select {
	case <-p.ctx.Done():
	case <-p.done:
	}
}

func (p *program) Stop(s service.Service) error {
	if p.cancel == nil {
		return nil
	}
	p.cancel()
	select {
	case <-p.done:
		return p.runErr
	case <-time.After(6 * time.Second):
		return errors.New("timed out stopping DNS filter")
	}
}

// Only the invoking CLI reads the operator file. The privileged service
// receives bounded content, never an arbitrary path to open.
func profileInput(args []string) error {
	if len(args) < 2 || (args[0] != "profile-preview" && args[0] != "profile-apply") {
		return nil
	}
	f := os.Stdin
	if args[1] != "-" {
		var err error
		f, err = os.Open(args[1])
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
	}
	data, err := io.ReadAll(io.LimitReader(f, policy.MaxProfileBytes+1))
	if err != nil {
		return err
	}
	if len(data) > policy.MaxProfileBytes {
		return errors.New("profile document exceeds 64 KiB")
	}
	args[1] = string(data)
	return nil
}

func adminCommand(file string, offline, recoverLists bool, args []string) (err error) {
	cfg, err := lib.ConfigFromFile(file)
	if err != nil {
		return err
	}
	if err = cfg.Validate(); err != nil {
		return err
	}
	if !cfg.Database.Enabled {
		return errors.New("administration requires database.enabled")
	}
	if err = profileInput(args); err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var result any
	if offline {
		store, openErr := storage.OpenWithRetention(ctx, cfg.Database.Path, cfg.Database.Retention)
		if openErr != nil {
			return openErr
		}
		defer func() { err = errors.Join(err, store.Close()) }()
		manager, startErr := offlinePolicy(ctx, cfg, store, args[0], recoverLists)
		if startErr != nil {
			return startErr
		}
		result, err = manager.Execute(ctx, args)
	} else {
		result, err = policy.Call(ctx, cfg.Database.Path, args)
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
