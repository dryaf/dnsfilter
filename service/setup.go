package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/lib"
)

func checkedConfig(file, override string) (*lib.Config, error) {
	cfg, err := lib.ConfigFromFile(file)
	if err != nil {
		return nil, err
	}
	if override != "" {
		cfg.ListenAddr = override
	}
	return cfg, cfg.Validate()
}

func reviewSetup(out io.Writer, file, override string, check lib.SetupChecks) error {
	cfg, err := checkedConfig(file, override)
	if err != nil {
		return err
	}
	if check.Gateway {
		check.Addresses, err = gatewayAddresses(check.WireGuard)
		if err != nil {
			return err
		}
	}
	report, err := cfg.CheckSetup(check)
	if err != nil {
		return err
	}
	if check.Gateway && cfg.Database.Enabled {
		if err = preflightPolicy(cfg); err != nil {
			if errors.Is(err, policy.ErrDefaultLists) {
				return fmt.Errorf("%w. Keep upstream mode until you refresh and enable a default list. For a stopped gateway see -offline -recoverLists", err)
			}
			return fmt.Errorf("gateway policy check failed on a temporary SQLite copy: %w", err)
		}
		report += "SQLite migration and stored policy checked on a private copy\n"
	}
	if !check.Gateway {
		next := "make preflight"
		if check.WireGuard || cfg.Dashboard.Enabled {
			next += " WG=yes"
		}
		report += "Local review only. Check the same configuration on the gateway with " + next + ".\n"
	}
	_, err = io.WriteString(out, report)
	return err
}
