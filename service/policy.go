package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
	"github.com/dryaf/dnsfilter/lib"
)

// Run migrations, preset seeding and policy compilation on a disposable copy.
func preflightPolicy(cfg *lib.Config) error { return inspectPolicy(cfg, nil) }

func inspectPolicy(cfg *lib.Config, observe func([]policy.Source)) (err error) {
	ctx := context.Background()
	dir, err := os.MkdirTemp("", "dnsfilter-check-*")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()
	path := filepath.Join(dir, "check.db")
	if err = storage.CopyForCheck(ctx, cfg.Database.Path, path); err != nil {
		return err
	}
	store, err := storage.OpenWithRetention(ctx, path, cfg.Database.Retention)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	m, err := cfg.LoadPolicy(ctx, store)
	if err == nil && observe != nil {
		observe(m.Sources())
	}
	return err
}

func offlinePolicy(ctx context.Context, cfg *lib.Config, store *storage.Store, verb string, repair bool) (*policy.Manager, error) {
	m, err := cfg.LoadPolicy(ctx, store)
	if !repair {
		if errors.Is(err, policy.ErrDefaultLists) {
			return nil, fmt.Errorf("%w. To repair while stopped, use -offline -recoverLists -admin list", err)
		}
		return m, err
	}
	if err == nil {
		return nil, errors.New("default lists are healthy. Omit -recoverLists")
	}
	if !errors.Is(err, policy.ErrDefaultLists) {
		return nil, err
	}
	switch verb {
	case "list", "add", "refresh", "enable", "disable":
		slog.Warn("Offline list repair. Run -checkPolicy before restarting DNS")
		return policy.NewWithProfiles(ctx, store, cfg.Blocklists, false, cfg.ProfileOptions())
	default:
		return nil, errors.New("list repair permits only list, add, refresh, enable and disable")
	}
}
