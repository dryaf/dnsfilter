package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/dryaf/dnsfilter/internal/policy"
	"github.com/dryaf/dnsfilter/internal/storage"
)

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
	cfg, err := checkedConfig(configFile, "")
	if err != nil {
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
	cfg, err := checkedConfig(file, "")
	if err != nil {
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
