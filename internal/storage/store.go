// Package storage owns the optional local SQLite database. DNS handlers do
// not depend on the database or on the progress of its maintenance worker.
package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite" // Register the pure-Go database/sql driver.
)

// Store holds the gateway's exclusive ownership lock until SQLite closes.
type Store struct {
	retention              Retention
	purgeEpoch             atomic.Uint64
	db                     *sql.DB
	lock                   *os.File
	path                   string
	failures               atomic.Uint64
	lastWriteFailure       atomic.Int64
	lastMaintenanceFailure atomic.Int64
	status                 atomic.Pointer[Metrics]
}

// Metrics is a point-in-time sample. Reading it never queries SQLite.
type Metrics struct {
	SchemaVersion       int    `json:"schema_version"`
	SizeBytes           int64  `json:"size_bytes"`
	WALBytes            int64  `json:"wal_bytes"`
	FreeBytes           uint64 `json:"free_bytes"`
	WriteFailures       uint64 `json:"write_failures"`
	MaintenanceFailures uint64 `json:"maintenance_failures"`
	LastMaintenance     int64  `json:"last_maintenance_unix"`
}

// Metrics returns the last completed sample.
func (s *Store) Metrics() Metrics {
	m := *s.status.Load()
	m.WriteFailures = s.failures.Load()
	return m
}

func connect(path string, readOnly bool) (*sql.DB, error) {
	u := url.URL{Scheme: "file", Path: path}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(1000)")
	q.Add("_pragma", "foreign_keys(1)")
	q.Add("_pragma", "trusted_schema(0)")
	q.Set("mode", "rw")
	if readOnly {
		q.Set("mode", "ro")
		// Even a read-only WAL connection can create -shm and -wal as
		// the preflight user. Standalone files need neither. Never ignore
		// committed changes that are still in a live WAL.
		_, walErr := os.Lstat(path + "-wal")
		_, journalErr := os.Lstat(path + "-journal")
		if errors.Is(walErr, os.ErrNotExist) && errors.Is(journalErr, os.ErrNotExist) {
			q.Set("immutable", "1")
		}
	} else {
		q.Set("_txlock", "immediate")
	}
	u.RawQuery = q.Encode()
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, err
	}
	// Serialize transactions, including migrations and maintenance. DSN
	// pragmas also apply if database/sql replaces the physical connection.
	db.SetMaxOpenConns(1)
	return db, nil
}

func acquire(path string) (*os.File, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := checkDirectory(dir); err != nil {
		return nil, err
	}
	// The operator selects an absolute path in a dedicated directory.
	// #nosec G304 -- O_NOFOLLOW rejects a symlink at the lock path.
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("cannot acquire exclusive database lock: %w", err)
	}
	return lock, nil
}

func checkDirectory(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("database directory %q must be a dedicated directory without group or public write access", dir)
	}
	return nil
}

func checkFiles(path string) error {
	mainExists := false
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		info, err := os.Lstat(path + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if suffix == "" {
			mainExists = true
		} else if !mainExists {
			return fmt.Errorf("database missing beside %q", path+suffix)
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return fmt.Errorf("expected a private regular database file at %q (mode 0600)", path+suffix)
		}
	}
	return nil
}

// Open initializes a fresh store or upgrades an existing one before serving.
func Open(ctx context.Context, path string) (*Store, error) {
	return OpenWithRetention(ctx, path, DefaultRetention())
}

// OpenWithRetention applies the operator's retention windows to reads and cleanup.
func OpenWithRetention(ctx context.Context, path string, retention Retention) (*Store, error) {
	if retention == (Retention{}) {
		retention = DefaultRetention()
	}
	if err := retention.Validate(); err != nil {
		return nil, err
	}
	lock, err := acquire(path)
	if err != nil {
		return nil, err
	}
	s := &Store{path: path, lock: lock, retention: retention}
	if err = s.initialize(ctx); err != nil {
		return nil, errors.Join(err, s.Close())
	}
	return s, nil
}

func (s *Store) initialize(ctx context.Context) error {
	if err := checkFiles(s.path); err != nil {
		return err
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	s.db, err = connect(s.path, false)
	if err != nil {
		return err
	}
	return s.upgrade(ctx, schemaVersion, migrations)
}

func (s *Store) upgrade(ctx context.Context, target int, files fs.FS) error {
	version, err := inspect(ctx, s.db)
	if err != nil {
		return err
	}
	if err = checkSpace(s.path, version < target); err != nil {
		return err
	}
	if version > 0 && version < target {
		name := s.path + ".before-v" + strconv.Itoa(target) + "-" + strconv.FormatInt(time.Now().UnixNano(), 10)
		if err = snapshot(ctx, s.db, name); err != nil {
			return fmt.Errorf("pre-migration backup: %w", err)
		}
		slog.Info("verified database backup", "path", name)
	}
	var mode string
	if err = s.db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil {
		return err
	}
	if mode != "wal" {
		return fmt.Errorf("SQLite WAL unavailable, journal mode %q", mode)
	}
	if err = s.migrate(ctx, version, target, files); err != nil {
		return err
	}
	return s.sample()
}

// LastFailures returns bounded recent event timestamps without accessing SQLite.
func (s *Store) LastFailures() (int64, int64) {
	return s.lastWriteFailure.Load(), s.lastMaintenanceFailure.Load()
}

// Write serializes a short write transaction. Never call it in a DNS handler.
func (s *Store) Write(ctx context.Context, apply func(*sql.Tx) error) error {
	return s.write(ctx, apply, true)
}

func (s *Store) write(ctx context.Context, apply func(*sql.Tx) error, policy bool) (err error) {
	defer func() {
		if err != nil && ctx.Err() == nil {
			s.failures.Add(1)
			if policy {
				s.lastWriteFailure.Store(time.Now().Unix())
			}
		}
	}()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = apply(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// Close releases SQLite before allowing another gateway to acquire the lock.
func (s *Store) Close() error {
	var err error
	if s.db != nil {
		err = s.db.Close()
	}
	return errors.Join(err, s.lock.Close())
}

func freeSpace(dir string) (uint64, error) {
	var fs unix.Statfs_t
	if err := unix.Statfs(dir, &fs); err != nil {
		return 0, err
	}
	if fs.Bsize <= 0 {
		return 0, errors.New("invalid filesystem block size")
	}
	return uint64(fs.Bavail) * uint64(fs.Bsize), nil
}

func (s *Store) sample() error {
	m := Metrics{SchemaVersion: schemaVersion}
	if old := s.status.Load(); old != nil {
		m = *old
	}
	disk, err := DiskUsage(s.path)
	if err != nil {
		return err
	}
	m.SizeBytes, m.WALBytes, m.FreeBytes = disk.SizeBytes, disk.WALBytes, disk.FreeBytes
	s.status.Store(&m)
	return nil
}

// DiskUsage samples file sizes and available space without opening SQLite.
func DiskUsage(path string) (Metrics, error) {
	var m Metrics
	info, err := os.Stat(path)
	if err != nil {
		return Metrics{}, err
	}
	m.SizeBytes = info.Size()
	m.WALBytes = 0
	wal, err := os.Stat(path + "-wal")
	if err == nil {
		m.WALBytes = wal.Size()
	} else if !errors.Is(err, os.ErrNotExist) {
		return Metrics{}, err
	}
	m.FreeBytes, err = freeSpace(filepath.Dir(path))
	if err != nil {
		return Metrics{}, err
	}
	return m, nil
}

// Maintain runs until cancellation. A failed checkpoint is retried on the
// next tick without interrupting DNS. SQLite also auto-checkpoints on writes.
func (s *Store) Maintain(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			err := s.checkpoint(ctx)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				slog.Warn("database maintenance failed", "error", err)
			}
		}
	}
}

func (s *Store) checkpoint(ctx context.Context) error {
	var busy, frames, flushed int
	err := s.db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)").Scan(&busy, &frames, &flushed)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil && busy != 0 {
		err = errors.New("database checkpoint busy")
	}
	if err != nil {
		s.failures.Add(1)
	}
	err = errors.Join(err, s.sample())
	m := s.Metrics()
	if err != nil {
		m.MaintenanceFailures++
		s.lastMaintenanceFailure.Store(time.Now().Unix())
	} else {
		m.LastMaintenance = time.Now().Unix()
	}
	s.status.Store(&m)
	return err
}
