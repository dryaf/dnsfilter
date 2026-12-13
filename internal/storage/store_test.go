package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

func testPath(t *testing.T) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "state", "test #1?.db")
}

func openStore(t *testing.T, path string) *Store {
	t.Helper()
	s, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return s
}

func execSQL(t *testing.T, db *sql.DB, query string) {
	t.Helper()
	if _, err := db.Exec(query); err != nil {
		t.Fatal(err)
	}
}

func checkValue(t *testing.T, db *sql.DB, query, want string) {
	t.Helper()
	var got string
	if err := db.QueryRow(query).Scan(&got); err != nil || got != want {
		t.Fatalf("%s: got %q want %q err=%v", query, got, want, err)
	}
}

func TestInitializeAndRestart(t *testing.T) {
	path := testPath(t)
	if err := Check(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("preflight created state")
	}
	for i := range 2 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			s := openStore(t, path)
			checkValue(t, s.db, "SELECT count(*) FROM schema_migrations", fmt.Sprint(SchemaVersion))
			checkValue(t, s.db, "PRAGMA user_version", fmt.Sprint(SchemaVersion))
			checkValue(t, s.db, "PRAGMA journal_mode", "wal")
			checkValue(t, s.db, "PRAGMA foreign_keys", "1")
			checkValue(t, s.db, "PRAGMA busy_timeout", "1000")
			checkValue(t, s.db, "SELECT sqlite_version()", "3.54.1")
			if _, err := Open(t.Context(), path); err == nil {
				t.Fatal("accepted a second owner")
			}
			if err := Check(t.Context(), path); err != nil {
				t.Fatal(err)
			}
			for _, file := range []string{path, path + "-wal", path + "-shm", path + ".lock", filepath.Dir(path)} {
				info, err := os.Stat(file)
				if err != nil || info.Mode().Perm()&0077 != 0 {
					t.Errorf("private state: %s %v %v", file, info, err)
				}
			}
			m := s.Metrics()
			if m.FreeBytes == 0 || m.SchemaVersion != SchemaVersion || m.SizeBytes == 0 {
				t.Fatalf("metrics: %+v", m)
			}
			s.db.SetMaxIdleConns(0)
			checkValue(t, s.db, "PRAGMA foreign_keys", "1")
		})
	}
}

func TestInvalidStateRejected(t *testing.T) {
	for label, script := range map[string]string{
		"newer":            "PRAGMA user_version=9",
		"unrelated":        "CREATE TABLE unrelated(a INTEGER)",
		"incomplete":       "PRAGMA user_version=1",
		"history mismatch": "CREATE TABLE schema_migrations(version INTEGER, applied_at INTEGER); PRAGMA user_version=1",
	} {
		t.Run(label, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state.db")
			if err := os.WriteFile(path, nil, 0600); err != nil {
				t.Fatal(err)
			}
			db, err := connect(path, false)
			if err != nil {
				t.Fatal(err)
			}
			execSQL(t, db, script)
			if err = db.Close(); err != nil {
				t.Fatal(err)
			}
			before := readTestFile(t, path)
			if err := Check(t.Context(), path); err == nil {
				t.Fatal("check accepted invalid database")
			}
			if _, err := Open(t.Context(), path); err == nil {
				t.Fatal("opened invalid database")
			}
			after := readTestFile(t, path)
			if string(before) != string(after) {
				t.Fatal("incompatible database modified")
			}
		})
	}
}

func TestUnsafeFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "database")
	if err := os.Symlink("missing", path); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.Context(), path); err == nil {
		t.Fatal("followed a symlink")
	}
	if _, err := Open(t.Context(), "/proc/dnsfilter-test/state.db"); err == nil {
		t.Fatal("read-only state accepted")
	}
}

func TestMigrationFailureRollsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.db")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	db, err := connect(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	s := &Store{db: db}
	bad := fstest.MapFS{"migrations/001_fail.sql": {Data: []byte("CREATE TABLE partial(x INTEGER); INSERT INTO missing VALUES(1);")}}
	if err := s.migrate(t.Context(), 0, 1, bad); err == nil {
		t.Fatal("invalid migration succeeded")
	}
	checkValue(t, db, "SELECT count(*) FROM sqlite_schema", "0")
	checkValue(t, db, "PRAGMA user_version", "0")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := s.migrate(ctx, 0, SchemaVersion, migrations); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled migration: %v", err)
	}
	if err := s.migrate(t.Context(), 0, SchemaVersion, migrations); err != nil {
		t.Fatal(err)
	}
	checkValue(t, db, "PRAGMA user_version", fmt.Sprint(SchemaVersion))
}

func TestBackupAndRestore(t *testing.T) {
	path := testPath(t)
	backup := path + ".bak"
	t.Run("source", func(t *testing.T) {
		s := openStore(t, path)
		execSQL(t, s.db, "CREATE TABLE testdata (n INTEGER); INSERT INTO testdata VALUES (42)")
		if err := Backup(t.Context(), path, backup); err == nil {
			t.Fatal("backup while running")
		}
		if err := snapshot(t.Context(), s.db, backup); err != nil {
			t.Fatal(err)
		}
		execSQL(t, s.db, "UPDATE testdata SET n=43")
		if _, err := Restore(t.Context(), path, backup); err == nil {
			t.Fatal("restore while running")
		}
	})
	if err := Backup(t.Context(), path, backup); err == nil {
		t.Fatal("overwrote backup")
	}
	if err := Backup(t.Context(), path, backup+"2"); err != nil {
		t.Fatal(err)
	}
	broken := path + ".bad"
	if err := os.WriteFile(broken, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(t.Context(), path, broken); err == nil {
		t.Fatal("corrupt backup accepted")
	}
	previous, err := Restore(t.Context(), path, backup)
	if err != nil {
		t.Fatal(err)
	}
	checkValue(t, openStore(t, path).db, "SELECT n FROM testdata", "42")
	checkValue(t, openStore(t, previous).db, "SELECT n FROM testdata", "43")
}

func TestWriterBusyAndRecovery(t *testing.T) {
	path := testPath(t)
	s := openStore(t, path)
	db, err := connect(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	execSQL(t, db, "BEGIN IMMEDIATE")
	start := time.Now()
	err = s.Write(t.Context(), func(tx *sql.Tx) error { _, err := tx.Exec("CREATE TABLE busy(n)"); return err })
	var sqliteErr *sqlite.Error
	if !errors.As(err, &sqliteErr) || sqliteErr.Code() != sqlite3.SQLITE_BUSY || s.Metrics().WriteFailures != 1 || time.Since(start) > 3*time.Second {
		t.Fatalf("expected bounded SQLITE_BUSY: %v", err)
	}
	execSQL(t, db, "ROLLBACK")
	execSQL(t, s.db, "CREATE TABLE recovered(n)")
}

func TestDiskFullRollback(t *testing.T) {
	s := openStore(t, testPath(t))
	var pages int
	if err := s.db.QueryRow("PRAGMA page_count").Scan(&pages); err != nil {
		t.Fatal(err)
	}
	execSQL(t, s.db, fmt.Sprintf("PRAGMA max_page_count=%d", pages))
	err := s.Write(t.Context(), func(tx *sql.Tx) error { _, err := tx.Exec("CREATE TABLE oversized(n)"); return err })
	var sqliteErr *sqlite.Error
	if !errors.As(err, &sqliteErr) || sqliteErr.Code() != sqlite3.SQLITE_FULL || s.Metrics().WriteFailures != 1 {
		t.Fatalf("expected SQLITE_FULL: %v", err)
	}
	checkValue(t, s.db, "SELECT count(*) FROM schema_migrations", fmt.Sprint(SchemaVersion))
	execSQL(t, s.db, "PRAGMA max_page_count=500")
	execSQL(t, s.db, "CREATE TABLE recovered(n)")
}

func TestMaintenanceLifecycle(t *testing.T) {
	s := openStore(t, testPath(t))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); s.Maintain(ctx, time.Millisecond) }()
	deadline := time.Now().Add(2 * time.Second)
	for s.Metrics().LastMaintenance == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("maintenance did not exit")
	}
	if s.Metrics().LastMaintenance == 0 {
		t.Fatal("maintenance never ran")
	}
	if err := s.checkpoint(ctx); !errors.Is(err, context.Canceled) || s.Metrics().MaintenanceFailures != 0 || s.Metrics().WriteFailures != 0 {
		t.Fatalf("shutdown counted as a failure: %v %+v", err, s.Metrics())
	}
	if err := s.db.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.checkpoint(t.Context()); err == nil || s.Metrics().MaintenanceFailures != 1 || s.Metrics().WriteFailures != 1 {
		t.Fatal("failure not recorded")
	}
}

func TestUpgradePreservesVerifiedPreviousVersion(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprint("failed=", fail), func(t *testing.T) {
			path := testPath(t)
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, nil, 0600); err != nil {
				t.Fatal(err)
			}
			db, err := connect(path, false)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			s := &Store{path: path, db: db}
			first, err := migrations.ReadFile("migrations/001_schema.sql")
			if err != nil {
				t.Fatal(err)
			}
			if err := s.upgrade(t.Context(), 1, fstest.MapFS{"migrations/001_schema.sql": {Data: first}}); err != nil {
				t.Fatal(err)
			}
			script := "CREATE TABLE example(x INTEGER);"
			if fail {
				script += "INSERT INTO missing VALUES(1);"
			}
			files := fstest.MapFS{"migrations/001_schema.sql": {}, "migrations/002_example.sql": {Data: []byte(script)}}
			err = s.upgrade(t.Context(), 2, files)
			if (err != nil) != fail {
				t.Fatalf("upgrade: %v", err)
			}
			if fail {
				checkValue(t, s.db, "PRAGMA user_version", "1")
				checkValue(t, s.db, "SELECT count(*) FROM sqlite_schema WHERE name='example'", "0")
			} else {
				checkValue(t, s.db, "PRAGMA user_version", "2")
				checkValue(t, s.db, "SELECT count(*) FROM schema_migrations", "2")
			}
			names, err := filepath.Glob(filepath.Join(filepath.Dir(path), "*.before-v2-*"))
			if err != nil || len(names) != 1 {
				t.Fatalf("backups=%v error=%v", names, err)
			}
			if err := Check(t.Context(), names[0]); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestOfflinePreflightLeavesNoJournals(t *testing.T) {
	path := testPath(t)
	t.Run("initialize", func(t *testing.T) { openStore(t, path) })
	if err := Check(t.Context(), path); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"-shm", "-wal", "-journal"} {
		if _, err := os.Stat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("check left %s behind: %v", suffix, err)
		}
	}
}

func TestRejectOrphanedJournals(t *testing.T) {
	path := filepath.Join(t.TempDir(), "db")
	if err := os.WriteFile(path+"-wal", []byte("orphaned"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Check(t.Context(), path); err == nil {
		t.Fatal("preflight accepted orphaned WAL")
	}
	if _, err := Open(t.Context(), path); err == nil {
		t.Fatal("opened beside orphaned WAL")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("created database beside orphaned WAL")
	}
}

func TestCancelledWriteRollsBack(t *testing.T) {
	s := openStore(t, testPath(t))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "CREATE TABLE interrupted(n INTEGER)"); err != nil {
			return err
		}
		cancel()
		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) || s.Metrics().WriteFailures != 0 {
		t.Fatalf("cancelled transaction: %v %+v", err, s.Metrics())
	}
	checkValue(t, s.db, "SELECT count(*) FROM sqlite_schema WHERE name='interrupted'", "0")
	checkValue(t, s.db, "PRAGMA foreign_keys", "1")
}

func TestRestorePreservesUncleanState(t *testing.T) {
	path := testPath(t)
	backup := path + ".snapshot"
	t.Run("initialize", func(t *testing.T) { openStore(t, path) })
	if err := Backup(t.Context(), path, backup); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+"-wal", []byte("unclean"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(t.Context(), path, backup); err == nil {
		t.Fatal("replaced database beside stale WAL")
	}
	if data := readTestFile(t, path+"-wal"); string(data) != "unclean" {
		t.Fatalf("lost journal: %q", data)
	}
}

func readTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- test fixture in t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestUpgradePreviousSchemas(t *testing.T) {
	for version := 1; version < SchemaVersion; version++ {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "state", "gateway.db")
			createHistoricalDatabase(t, path, version)
			if err := Check(t.Context(), path); err != nil {
				t.Fatal(err)
			}
			db := openStore(t, path).db
			checkValue(t, db, "PRAGMA user_version", fmt.Sprint(SchemaVersion))
			if version >= 2 {
				checkValue(t, db, "SELECT d.name FROM blocklists b JOIN domain_sources s ON s.revision=b.active JOIN domains d ON d.id=s.domain WHERE b.name='base'", "block.test")
				checkValue(t, db, "SELECT count(*) FROM blocklists WHERE profiles_only=0 AND enabled=(name='base')", "2")
				checkValue(t, db, "SELECT count(*) FROM custom_rules WHERE schedule='' AND action='deny'", "1")
			}
			if version >= 3 {
				checkValue(t, db, "SELECT count FROM statistics_hourly WHERE source='resolver'", "42")
			}
			if version >= 4 {
				checkValue(t, db, "SELECT history_rows FROM settings WHERE id=1", "50")
			}
			if version >= 5 {
				checkValue(t, db, "SELECT source FROM profile_lists WHERE profile='home'", "base")
				checkValue(t, db, "SELECT count(*) FROM profile_rules WHERE schedule='' AND action='allow'", "1")
			}
			filesBefore, err := filepath.Glob(fmt.Sprintf("%s.before-v%d-*", path, SchemaVersion))
			if err != nil || len(filesBefore) != 1 {
				t.Fatal("missing pre-upgrade snapshot", err)
			}
			backup, err := connect(filesBefore[0], true)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = backup.Close() }()
			if got, err := inspect(t.Context(), backup); err != nil || got != version {
				t.Fatalf("snapshot schema %d, want %d, error %v", got, version, err)
			}
		})
	}
}

func createHistoricalDatabase(t *testing.T, path string, version int) {
	t.Helper()
	if err := os.Mkdir(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	db, err := connect(path, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	}()
	files := migrationsThrough(t, version)
	s := &Store{path: path, db: db}
	if err = s.upgrade(t.Context(), version, files); err != nil {
		t.Fatal(err)
	}
	if version >= 2 {
		execSQL(t, db, `INSERT INTO blocklists(name,location,format,enabled)
			VALUES('base','file:base','domains',1),('paused','file:paused','domains',0);
			INSERT INTO domains VALUES(1,'block.test');
			INSERT INTO revisions VALUES(1,1,'digest',1,'','',1);
			INSERT INTO domain_sources VALUES(1,1);
			UPDATE blocklists SET active=1 WHERE name='base';
			INSERT INTO custom_rules VALUES(1,'exact','deny',0)`)
	}
	if version >= 3 {
		execSQL(t, db, "INSERT INTO statistics_hourly VALUES(3600,'ordinary','resolver',42)")
	}
	if version >= 4 {
		execSQL(t, db, "UPDATE settings SET history_rows=50 WHERE id=1")
	}
	if version >= 5 {
		execSQL(t, db, `INSERT INTO profiles VALUES('home',0,'inherit','local');
			INSERT INTO profile_lists VALUES('home','base');
			INSERT INTO profile_rules VALUES('home',1,'suffix','allow',0)`)
	}
}

func migrationsThrough(t *testing.T, version int) fstest.MapFS {
	t.Helper()
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries[:version] {
		name := "migrations/" + entry.Name()
		data, err := migrations.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	return files
}
