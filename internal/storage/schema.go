package storage

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

//go:embed migrations/*.sql
var migrations embed.FS

// SchemaVersion is the newest database format this build can read and write.
const SchemaVersion = 7

// inspect rejects unrelated databases and incomplete or newer schemas before
// changing journal mode or starting a migration.
func inspect(ctx context.Context, db *sql.DB) (int, error) {
	var check string
	if err := db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&check); err != nil {
		return 0, err
	}
	if check != "ok" {
		return 0, fmt.Errorf("database integrity check failed: %s", check)
	}
	var version int
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return 0, err
	}
	if version < 0 || version > SchemaVersion {
		return 0, fmt.Errorf("unsupported database schema %d (maximum %d)", version, SchemaVersion)
	}
	if version == 0 {
		var objects int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_schema").Scan(&objects); err != nil {
			return 0, err
		}
		if objects != 0 {
			return 0, errors.New("refusing to initialize an unrecognized database")
		}
		return 0, nil
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(DISTINCT version) FROM schema_migrations WHERE version BETWEEN 1 AND ? AND applied_at > 0", version).Scan(&count); err != nil {
		return 0, err
	}
	var total int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM schema_migrations").Scan(&total); err != nil {
		return 0, err
	}
	if count != version || total != version {
		return 0, errors.New("database migration history does not match schema version")
	}
	return version, nil
}

// Apply the complete pending sequence in one transaction. File names sort
// lexically and must start with contiguous three-digit version numbers.
func (s *Store) migrate(ctx context.Context, current, target int, files fs.FS) error {
	paths, err := fs.Glob(files, "migrations/*.sql")
	if err != nil {
		return err
	}
	if len(paths) != target {
		return errors.New("incomplete embedded migration set")
	}
	if current == len(paths) {
		return nil
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		for i, path := range paths {
			v := i + 1
			if !strings.HasPrefix(filepath.Base(path), fmt.Sprintf("%03d_", v)) {
				return fmt.Errorf("out of order migration %q", path)
			}
			if v <= current {
				continue
			}
			script, err := fs.ReadFile(files, path)
			if err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, string(script)); err != nil {
				return fmt.Errorf("apply %s: %w", path, err)
			}
			if _, err = tx.ExecContext(ctx, "INSERT INTO schema_migrations (version,applied_at) VALUES (?,unixepoch())", v); err != nil {
				return err
			}
			if _, err = tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version=%d", v)); err != nil {
				return err
			}
		}
		return nil
	})
}

// Check verifies a deployment candidate without creating a database or
// applying migrations. A first installation can have a missing parent.
func Check(ctx context.Context, path string) (err error) {
	if err := checkDirectory(filepath.Dir(path)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := checkFiles(path); err != nil {
		return err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return checkSpace(path, true)
	} else if err != nil {
		return err
	}
	db, err := connect(path, true)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	version, err := inspect(ctx, db)
	if err != nil {
		return err
	}
	return checkSpace(path, version < SchemaVersion)
}

func checkSpace(path string, upgrade bool) error {
	dir := filepath.Dir(path)
	free, err := freeSpace(dir)
	for errors.Is(err, os.ErrNotExist) && dir != filepath.Dir(dir) {
		dir = filepath.Dir(dir)
		free, err = freeSpace(dir)
	}
	if err != nil {
		return err
	}
	// Leave room for WAL writes, a snapshot and migration work.
	required := uint64(1 << 20)
	if upgrade {
		for _, name := range []string{path, path + "-wal"} {
			info, err := os.Stat(name)
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			if err != nil {
				return err
			}
			size := info.Size()
			if size < 0 || required > free || uint64(size) > (free-required)/2 {
				return errors.New("insufficient database space for snapshot and migration")
			}
			required += 2 * uint64(size)
		}
	}
	if free < required {
		return fmt.Errorf("insufficient database space: need %d bytes, have %d", required, free)
	}
	return nil
}
