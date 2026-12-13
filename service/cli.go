package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/dryaf/dnsfilter/internal/password"
	"github.com/dryaf/dnsfilter/lib"
)

type options struct {
	configFile, listenAddr, serviceAction              string
	wireGuard, hashPassword                            bool
	version, doctor, asJSON, probe                     bool
	checkConfig, checkPolicy, checkSetup, checkGateway bool
	peer, checkDNS                                     string
	localDNS                                           bool
	admin                                              string
	offline, recoverLists                              bool
	checkDB                                            bool
	backup, restore                                    string
}

func (o *options) register(flags *flag.FlagSet) {
	flags.StringVar(&o.configFile, "configFile", "", "Provide a yaml file.")
	flags.StringVar(&o.listenAddr, "listenAddress", "", "sample: 127.0.0.1:5300, this overrides the one in the config")
	flags.StringVar(&o.serviceAction, "service", "", "Control the system service.")
	flags.BoolVar(&o.wireGuard, "wg", false, "Check WireGuard access during setup or require wg-quick@wg0.service during installation")
	flags.BoolVar(&o.hashPassword, "hashPassword", false, "Generate an Argon2id admin hash from one password on stdin.")
	flags.BoolVar(&o.version, "version", false, "Show build and database compatibility information and exit.")
	flags.BoolVar(&o.doctor, "doctor", false, "Inspect configuration, policy and available runtime evidence without changing the gateway.")
	flags.BoolVar(&o.asJSON, "json", false, "Print -doctor or -version as JSON.")
	flags.BoolVar(&o.probe, "probe", false, "Also send bounded UDP and TCP DNS probes with -doctor.")
	flags.BoolVar(&o.checkConfig, "checkConfig", false, "Validate configuration without starting listeners; print the listen address as JSON.")
	flags.BoolVar(&o.checkPolicy, "checkPolicy", false, "Validate configuration and persisted filtering policy on a private temporary copy.")
	flags.BoolVar(&o.checkSetup, "checkSetup", false, "Review configuration and access locally, without reading gateway files.")
	flags.BoolVar(&o.checkGateway, "checkGateway", false, "Check local interface addresses, admin files and a private copy of stored policy.")
	flags.StringVar(&o.peer, "peer", "", "Check one source IP with -checkSetup or -checkGateway.")
	flags.BoolVar(&o.localDNS, "localDNS", false, "Check compatibility with system DNS at 127.0.0.1:53 during setup.")
	flags.StringVar(&o.checkDNS, "checkDNS", "", "Check UDP and TCP DNS at this local address and exit.")
	flags.StringVar(&o.admin, "admin", "", "Local command: profiles, profile-preview FILE, profile-apply FILE REVISION SHA256, statistics, observations, purge-observations, list, export, add, refresh, enable, enable-profiles, disable, remove, rollback, check, rules, allow, deny, revoke. Put flags before the command.")
	flags.BoolVar(&o.offline, "offline", false, "Run -admin with exclusive database ownership while stopped.")
	flags.BoolVar(&o.recoverLists, "recoverLists", false, "Repair missing default lists with -offline -admin list, add, refresh, enable or disable.")
	flags.BoolVar(&o.checkDB, "checkDatabase", false, "Check database compatibility and free space without migrating.")
	flags.StringVar(&o.backup, "backupDatabase", "", "Back up the stopped service's database to a new absolute path.")
	flags.StringVar(&o.restore, "restoreDatabase", "", "Restore the stopped service's database from an absolute backup path.")
}

func runMain(args []string) error {
	var o options
	flags := flag.NewFlagSet("dnsfilter", flag.ContinueOnError)
	o.register(flags)
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := o.validate(flags.Args()); err != nil {
		return err
	}
	return o.run(flags.Args())
}

func (o options) actionCount() int {
	actions := 0
	for _, selected := range []bool{
		o.version, o.doctor, o.hashPassword, o.admin != "", o.serviceAction != "",
		o.checkConfig, o.checkPolicy, o.checkSetup, o.checkGateway, o.checkDNS != "",
		o.checkDB, o.backup != "", o.restore != "",
	} {
		if selected {
			actions++
		}
	}
	return actions
}

func (o options) validate(args []string) error {
	if o.actionCount() > 1 {
		return errors.New("choose only one check, database operation or service control action")
	}
	if !o.checkSetup && !o.checkGateway && (o.peer != "" || o.localDNS) {
		return errors.New("-peer and -localDNS require -checkSetup or -checkGateway")
	}
	if o.recoverLists && !o.offline {
		return errors.New("-recoverLists requires -offline -admin")
	}
	if o.offline && o.admin == "" {
		return errors.New("-offline requires -admin")
	}
	if o.admin == "" && len(args) != 0 {
		return errors.New("unexpected positional arguments. Use -configFile for YAML or -admin for commands")
	}
	return o.validateReport()
}

func (o options) validateReport() error {
	if o.version && (o.wireGuard || o.listenAddr != "" || o.configFile != "") {
		return errors.New("use -version with optional -json")
	}
	if !o.doctor && o.probe {
		return errors.New("-probe requires -doctor")
	}
	if o.asJSON && !o.doctor && !o.version {
		return errors.New("-json requires -doctor or -version")
	}
	if o.doctor && o.listenAddr != "" {
		return errors.New("use -doctor with -configFile and optional -wg, -json or -probe")
	}
	return nil
}

func (o options) run(args []string) error {
	if o.version {
		return printVersion(os.Stdout, o.asJSON)
	}
	if o.doctor {
		return doctorCommand(os.Stdout, o.configFile, o.wireGuard, o.asJSON, o.probe)
	}
	if o.admin != "" {
		return adminCommand(o.configFile, o.offline, o.recoverLists, append([]string{o.admin}, args...))
	}
	if o.hashPassword {
		hash, err := password.Generate(os.Stdin)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(os.Stdout, hash)
		return err
	}
	if o.checkDB || o.backup != "" || o.restore != "" {
		return databaseCommand(o.configFile, o.backup, o.restore)
	}
	if o.checkSetup || o.checkGateway {
		return reviewSetup(os.Stdout, o.configFile, o.listenAddr, lib.SetupChecks{
			WireGuard: o.wireGuard, LocalDNS: o.localDNS, Peer: o.peer, Gateway: o.checkGateway,
		})
	}
	if o.checkConfig || o.checkPolicy {
		return checkConfigFile(o.configFile, o.listenAddr, o.checkPolicy)
	}
	if o.checkDNS != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return lib.CheckDNS(ctx, o.checkDNS)
	}

	return runService(o.configFile, o.listenAddr, o.serviceAction, o.wireGuard)
}
