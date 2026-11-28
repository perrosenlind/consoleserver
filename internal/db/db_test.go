package db

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/perrosenlind/consoleserver/internal/config"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func openSQLite(t *testing.T) (*DB, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "db", "csd.db")
	d, err := Open(context.Background(), Options{Driver: "sqlite", DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d, path
}

func TestSQLiteSuite(t *testing.T) {
	d, _ := openSQLite(t)
	runSuite(t, d)
}

func TestSQLitePragmas(t *testing.T) {
	d, _ := openSQLite(t)
	ctx := context.Background()
	// Check several pooled connections, not just one.
	conns := make([]interface{ Close() error }, 0, 3)
	for range 3 {
		c, err := d.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		var mode string
		var fk, sync, busy int
		_ = c.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode)
		_ = c.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&fk)
		_ = c.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&sync)
		_ = c.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busy)
		if mode != "wal" || fk != 1 || sync != 1 || busy != 5000 {
			t.Fatalf("pragmas: mode=%s fk=%d sync=%d busy=%d", mode, fk, sync, busy)
		}
	}
	for _, c := range conns {
		c.Close()
	}
	if d.Dialect() != SQLite || d.Ping(ctx) != nil {
		t.Fatal("dialect/ping")
	}
}

func TestReopenAndConcurrentMigrate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "csd.db")
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, err := Open(context.Background(), Options{DSN: path})
			if err == nil {
				d.Close()
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	d, err := Open(context.Background(), Options{DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var n int
	_ = d.QueryRow("SELECT COUNT(*) FROM schema_migrations").Scan(&n)
	ms, _ := Migrations(SQLite)
	if n != len(ms) {
		t.Fatalf("schema_migrations rows %d", n)
	}
}

func TestOpenErrors(t *testing.T) {
	ctx := context.Background()
	for name, o := range map[string]Options{
		"driver": {Driver: "mysql", DSN: "x"},
		"nopath": {Driver: "sqlite"},
		"nodsn":  {Driver: "postgres"},
		"pgdial": {Driver: "postgres", DSN: "postgres://u@127.0.0.1:1/x?connect_timeout=1"},
		"baddir": {DSN: "/dev/null/x/csd.db"},
	} {
		if _, err := Open(ctx, o); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestSchemaNewerThanBinary(t *testing.T) {
	d, _ := openSQLite(t)
	if _, err := d.Exec("INSERT INTO schema_migrations (version, name, applied_at) VALUES (999, 'future', '')"); err != nil {
		t.Fatal(err)
	}
	if err := d.Migrate(context.Background()); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("got %v", err)
	}
}

func TestMigrationRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	d, err := Open(context.Background(), Options{DSN: path, SkipMigrate: true})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	bad := []Migration{{Version: 1, Name: "ok", SQL: "CREATE TABLE a (id TEXT);\nCREATE TABLE b (id TEXT);"},
		{Version: 2, Name: "bad", SQL: "CREATE TABLE c (id TEXT);\nTHIS IS NOT SQL;"}}
	if err := d.migrate(context.Background(), bad); err == nil {
		t.Fatal("expected failure")
	}
	if v, _ := d.SchemaVersion(context.Background()); v != 1 {
		t.Fatalf("version %d", v)
	}
	var n int
	_ = d.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name = 'c'").Scan(&n)
	if n != 0 {
		t.Fatal("failed migration not rolled back")
	}
}

func TestLoadMigrations(t *testing.T) {
	fs := fstest.MapFS{
		"m/0001_init.sql":          {Data: []byte("A;")},
		"m/0001_init.postgres.sql": {Data: []byte("PG;")},
		"m/0002_more.sql":          {Data: []byte("B;")},
		"m/0002_more.sqlite.sql":   {Data: []byte("SQ;")},
	}
	pg, err := loadMigrations(fs, "m", Postgres)
	if err != nil || len(pg) != 2 || pg[0].SQL != "PG;" || pg[1].SQL != "B;" {
		t.Fatalf("%+v %v", pg, err)
	}
	sq, _ := loadMigrations(fs, "m", SQLite)
	if sq[0].SQL != "A;" || sq[1].SQL != "SQ;" || sq[1].Name != "more" {
		t.Fatalf("%+v", sq)
	}
	bad := map[string]fstest.MapFS{
		"name": {"m/init.sql": {}},
		"dup":  {"m/0001_a.sql": {}, "m/0001_b.sql": {}},
		"gap":  {"m/0001_a.sql": {}, "m/0003_b.sql": {}},
	}
	for name, f := range bad {
		if _, err := loadMigrations(f, "m", SQLite); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := loadMigrations(fstest.MapFS{}, "missing", SQLite); err == nil {
		t.Error("missing dir")
	}
	for _, dl := range []Dialect{SQLite, Postgres} {
		if ms, err := Migrations(dl); err != nil || len(ms) == 0 {
			t.Fatal(dl, err)
		}
	}
}

func TestSplitStatements(t *testing.T) {
	in := "-- comment\nCREATE TABLE a (\n  x TEXT DEFAULT 'a;b'\n);\n\n;\nINSERT INTO a VALUES ('1');\nSELECT 1"
	got := splitStatements(in)
	if len(got) != 3 || !strings.HasPrefix(got[0], "CREATE TABLE a") || got[1] != "INSERT INTO a VALUES ('1')" || got[2] != "SELECT 1" {
		t.Fatalf("%q", got)
	}
}

func TestRebind(t *testing.T) {
	if rebind(Postgres, "a = ? AND b = ?") != "a = $1 AND b = $2" || rebind(SQLite, "a = ?") != "a = ?" || rebind(Postgres, "x") != "x" {
		t.Fatal("rebind")
	}
	d := &DB{dialect: Postgres}
	if d.Rebind("?") != "$1" {
		t.Fatal(d.Rebind("?"))
	}
}

func TestTimeCodec(t *testing.T) {
	loc := time.FixedZone("X", 3600)
	tm := time.Date(2026, 5, 6, 7, 8, 9, 10, loc)
	s := EncodeTime(tm)
	if s != "2026-05-06T06:08:09.000000010Z" {
		t.Fatal(s)
	}
	back, err := DecodeTime(s)
	if err != nil || !back.Equal(tm) || back.Location() != time.UTC {
		t.Fatal(back, err)
	}
	if EncodeTime(time.Time{}) != "" {
		t.Fatal("zero")
	}
	if z, err := DecodeTime(""); err != nil || !z.IsZero() {
		t.Fatal("zero decode")
	}
	if _, err := DecodeTime("yesterday"); err == nil {
		t.Fatal("bad time")
	}
	// Lexicographic order equals chronological order.
	a, b := EncodeTime(tm), EncodeTime(tm.Add(time.Nanosecond))
	if a >= b {
		t.Fatal("ordering")
	}
}

func TestMapErr(t *testing.T) {
	if mapErr("x", nil) != nil {
		t.Fatal("nil")
	}
	cases := []struct {
		err  error
		code contracts.ErrorCode
	}{
		{&pgconn.PgError{Code: "23505"}, contracts.ErrConflict},
		{&pgconn.PgError{Code: "23503"}, contracts.ErrInvalid},
		{errors.New("UNIQUE constraint failed: t.c"), contracts.ErrConflict},
		{errors.New("FOREIGN KEY constraint failed"), contracts.ErrInvalid},
	}
	for _, c := range cases {
		if !hasCode(mapErr("x", c.err), c.code) {
			t.Errorf("%v", c.err)
		}
	}
	other := errors.New("disk on fire")
	if err := mapErr("x", other); !errors.Is(err, other) || hasCode(err, contracts.ErrConflict) {
		t.Fatal(err)
	}
}

func TestFromConfig(t *testing.T) {
	c := config.Default()
	c.StateDir = "/srv/csd"
	if o := FromConfig(c); o.Driver != "sqlite" || o.DSN != "/srv/csd/db/csd.db" {
		t.Fatalf("%+v", o)
	}
	c.Database = config.Database{Driver: "postgres", DSN: "postgres://x"}
	if o := FromConfig(c); o.Driver != "postgres" || o.DSN != "postgres://x" {
		t.Fatalf("%+v", o)
	}
}

func TestHelpers(t *testing.T) {
	if clampLimit(0, 10, 100) != 10 || clampLimit(500, 10, 100) != 100 || clampLimit(5, 10, 100) != 5 {
		t.Fatal("clamp")
	}
	if a, b := NewID(), NewID(); len(a) != 26 || a >= b {
		t.Fatal("ULIDs must be monotonic", a, b)
	}
	if b2i(true) != 1 || b2i(false) != 0 {
		t.Fatal("b2i")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("MustDocs must panic")
		}
	}()
	(&DB{}).MustDocs("nope")
}

func TestInTxRollback(t *testing.T) {
	d, _ := openSQLite(t)
	ctx := context.Background()
	sentinel := errors.New("stop")
	err := d.InTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO settings (key, value, updated_at) VALUES ('k', '1', '')"); err != nil {
			return err
		}
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatal(err)
	}
	if err := d.Settings().Get(ctx, "k", new(int)); !IsNotFound(err) {
		t.Fatal("transaction not rolled back")
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if err := d.InTx(cctx, func(*sql.Tx) error { return nil }); err == nil {
		t.Fatal("cancelled context must fail BeginTx")
	}
}

// Migration 0002 backfills name_source: a device named like its fingerprinted
// hostname was auto-created; everything else stays user-named.
func TestMigrationNameSourceBackfill(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "csd.db")
	d, err := Open(ctx, Options{Driver: "sqlite", DSN: path})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ms, _ := Migrations(SQLite)
	if len(ms) < 2 {
		t.Fatal("expected migration 0002")
	}
	// Rewind to schema 1, add legacy rows, re-run migration 0002.
	if _, err := d.ExecContext(ctx, "ALTER TABLE devices DROP COLUMN name_source"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, "DELETE FROM schema_migrations WHERE version = 2"); err != nil {
		t.Fatal(err)
	}
	ins := func(id, name, inv string) {
		if _, err := d.ExecContext(ctx, "INSERT INTO devices (id, name, inventory, labels, created_at, updated_at) VALUES (?, ?, ?, '{}', 't', 't')", id, name, inv); err != nil {
			t.Fatal(err)
		}
	}
	ins("a", "DC-FW01", `{"hostname":{"value":"DC-FW01","source":"fingerprint"}}`)
	ins("b", "Core", `{"hostname":{"value":"DC-FW01","source":"fingerprint"}}`)
	ins("c", "DC-FW03", `{"hostname":{"value":"DC-FW03","source":"manual"}}`)
	ins("d", "bare", `{}`)
	if err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"a": "auto", "b": "user", "c": "user", "d": "user"} {
		dv, err := d.Devices().Get(ctx, id)
		if err != nil || dv.NameSource != want {
			t.Fatalf("%s: %q %v want %q", id, dv.NameSource, err, want)
		}
	}
}
