package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// snapshot builds and verifies a standalone copy including committed WAL
// records. Publish only after verification, without replacing an old backup.
func snapshot(ctx context.Context, db *sql.DB, dest string) error {
	srcVersion, err := inspect(ctx, db)
	if err != nil {
		return err
	}
	if srcVersion == 0 {
		return errors.New("cannot back up an uninitialized database")
	}
	temp, err := os.CreateTemp(filepath.Dir(dest), ".dnsfilter-snapshot-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	defer func() { _ = os.Remove(name) }()
	if err = temp.Close(); err != nil {
		return err
	}
	if _, err = db.ExecContext(ctx, "VACUUM INTO ?", name); err != nil {
		return err
	}
	copyDB, err := connect(name, true)
	if err != nil {
		return err
	}
	version, err := inspect(ctx, copyDB)
	if err = errors.Join(err, copyDB.Close()); err != nil {
		return err
	}
	if version != srcVersion {
		return errors.New("backup schema version mismatch")
	}
	return os.Link(name, dest)
}

// CopyForCheck snapshots committed state for a dry run, including live WAL
// records. A new gateway has no source file and starts with an empty copy.
func CopyForCheck(ctx context.Context, path, dest string) (err error) {
	if err = Check(ctx, path); err != nil {
		return err
	}
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || info.Size() == 0 {
		return err
	}
	db, err := connect(path, true)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	return snapshot(ctx, db, dest)
}

// Backup requires a stopped service. The database and configuration can then
// be rolled back to the same point without losing intervening writes.
func Backup(ctx context.Context, path, dest string) (err error) {
	lock, err := acquire(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	if err = checkFiles(path); err != nil {
		return err
	}
	db, err := connect(path, false)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	return snapshot(ctx, db, dest)
}

// Restore prepares a verified file on the same filesystem and preserves the
// failed candidate before atomically installing the restored database.
func Restore(ctx context.Context, path, source string) (previous string, err error) {
	lock, err := acquire(path)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, lock.Close()) }()
	if err = checkFiles(path); err != nil {
		return "", err
	}
	if err = checkFiles(source); err != nil {
		return "", err
	}
	db, err := connect(source, true)
	if err != nil {
		return "", err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	suffix := strconv.FormatInt(time.Now().UnixNano(), 10)
	incoming := path + ".restoring-" + suffix
	if err = snapshot(ctx, db, incoming); err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(incoming) }()
	// Never combine a snapshot with journals from another database. If the
	// service crashed, leave the original set intact for offline recovery.
	for _, ext := range []string{"-wal", "-shm", "-journal"} {
		if _, err = os.Lstat(path + ext); !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("cannot safely restore beside %s, preserve the old database directory first", path+ext)
		}
	}
	if _, err = os.Stat(path); err == nil {
		previous = path + ".previous-" + suffix
		if err = os.Link(path, previous); err != nil {
			return "", err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err = ctx.Err(); err != nil {
		return "", err
	}
	if err = os.Rename(incoming, path); err != nil {
		return "", err
	}
	return previous, nil
}
