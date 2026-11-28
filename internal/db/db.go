// Package db opens the csd database (SQLite via modernc.org/sqlite, or
// PostgreSQL via pgx), applies embedded versioned migrations and provides
// typed repositories.
//
// Portability rules: SQL is written with '?' placeholders (rebound to $n for
// postgres), booleans are INTEGER 0/1, JSON is TEXT, and timestamps are TEXT
// in a fixed-width UTC format that sorts lexicographically (see EncodeTime).
package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // registers "pgx"
	"github.com/oklog/ulid/v2"
	_ "modernc.org/sqlite" // registers "sqlite"

	"github.com/perrosenlind/consoleserver/internal/config"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Dialect is the SQL backend.
type Dialect string

const (
	SQLite   Dialect = "sqlite"
	Postgres Dialect = "postgres"
)

// Options configures Open.
type Options struct {
	Driver string // "sqlite" (default) or "postgres"
	// DSN: for sqlite the database file path; for postgres a pgx DSN/URL.
	DSN          string
	MaxOpenConns int           // default 4 (sqlite) / 10 (postgres)
	BusyTimeout  time.Duration // sqlite busy_timeout; default 5s
	// SkipMigrate opens without applying migrations.
	SkipMigrate bool
}

// FromConfig derives Options from the shared configuration; sqlite uses
// <state_dir>/db/csd.db.
func FromConfig(c *config.Config) Options {
	o := Options{Driver: c.Database.Driver, DSN: c.Database.DSN}
	if o.Driver == "" || o.Driver == config.DriverSQLite {
		o.Driver, o.DSN = string(SQLite), c.DBPath()
	}
	return o
}

// DB is an open database with its dialect.
type DB struct {
	*sql.DB
	dialect Dialect
}

// Open opens the database, verifies connectivity and applies migrations.
func Open(ctx context.Context, o Options) (*DB, error) {
	if o.BusyTimeout <= 0 {
		o.BusyTimeout = 5 * time.Second
	}
	var (
		sdb *sql.DB
		err error
		d   = &DB{}
	)
	switch Dialect(o.Driver) {
	case SQLite, "":
		d.dialect = SQLite
		if o.DSN == "" {
			return nil, errors.New("db: sqlite requires a database path")
		}
		if err := os.MkdirAll(filepath.Dir(o.DSN), 0o750); err != nil {
			return nil, fmt.Errorf("db: %w", err)
		}
		sdb, err = sql.Open("sqlite", sqliteDSN(o.DSN, o.BusyTimeout))
		if o.MaxOpenConns <= 0 {
			o.MaxOpenConns = 4
		}
	case Postgres:
		d.dialect = Postgres
		if o.DSN == "" {
			return nil, errors.New("db: postgres requires a DSN")
		}
		sdb, err = sql.Open("pgx", o.DSN)
		if o.MaxOpenConns <= 0 {
			o.MaxOpenConns = 10
		}
	default:
		return nil, fmt.Errorf("db: unknown driver %q", o.Driver)
	}
	if err != nil {
		return nil, fmt.Errorf("db: %w", err)
	}
	sdb.SetMaxOpenConns(o.MaxOpenConns)
	sdb.SetMaxIdleConns(o.MaxOpenConns)
	sdb.SetConnMaxIdleTime(5 * time.Minute)
	d.DB = sdb
	if err := retryBusy(ctx, o.BusyTimeout, func() error { return sdb.PingContext(ctx) }); err != nil {
		sdb.Close()
		return nil, fmt.Errorf("db: ping: %w", err)
	}
	if !o.SkipMigrate {
		if err := retryBusy(ctx, o.BusyTimeout, func() error { return d.Migrate(ctx) }); err != nil {
			sdb.Close()
			return nil, err
		}
	}
	return d, nil
}

// isBusy reports SQLITE_BUSY/SQLITE_LOCKED errors. Opening a fresh
// connection runs "PRAGMA journal_mode(WAL)", which can fail with
// SQLITE_BUSY immediately (the busy handler is not consulted for the
// journal-mode switch) while another connection holds the database.
func isBusy(err error) bool {
	if err == nil {
		return false
	}
	m := err.Error()
	return strings.Contains(m, "SQLITE_BUSY") || strings.Contains(m, "database is locked") || strings.Contains(m, "SQLITE_LOCKED")
}

// retryBusy runs fn, retrying with a short backoff while it fails with a
// busy error, for at most budget.
func retryBusy(ctx context.Context, budget time.Duration, fn func() error) error {
	deadline := time.Now().Add(budget)
	wait := 5 * time.Millisecond
	for {
		err := fn()
		if !isBusy(err) || time.Now().After(deadline) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(wait):
		}
		wait = min(wait*2, 200*time.Millisecond)
	}
}

// sqliteDSN sets per-connection pragmas through the DSN so every pooled
// connection gets them; _txlock=immediate makes BEGIN take the write lock,
// avoiding lock-upgrade deadlocks and serialising concurrent migrators.
func sqliteDSN(path string, busy time.Duration) string {
	q := []string{
		"_pragma=busy_timeout(" + strconv.FormatInt(busy.Milliseconds(), 10) + ")",
		"_pragma=journal_mode(WAL)",
		"_pragma=synchronous(NORMAL)",
		"_pragma=foreign_keys(1)",
		"_txlock=immediate",
	}
	return "file:" + path + "?" + strings.Join(q, "&")
}

// Dialect returns the backend dialect.
func (d *DB) Dialect() Dialect { return d.dialect }

// Ping checks connectivity; suitable as an obs health check.
func (d *DB) Ping(ctx context.Context) error { return d.PingContext(ctx) }

// Rebind converts '?' placeholders to the dialect's form. SQL passed here
// must not contain '?' inside string literals.
func (d *DB) Rebind(q string) string { return rebind(d.dialect, q) }

func rebind(dl Dialect, q string) string {
	if dl != Postgres || !strings.Contains(q, "?") {
		return q
	}
	var b strings.Builder
	b.Grow(len(q) + 8)
	n := 0
	for i := range len(q) {
		if q[i] == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteByte(q[i])
	}
	return b.String()
}

// querier is satisfied by *sql.DB and *sql.Tx.
type querier interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

// conn binds a querier to a dialect for repositories.
type conn struct {
	q  querier
	dl Dialect
}

func (c conn) exec(ctx context.Context, q string, args ...any) (sql.Result, error) {
	return c.q.ExecContext(ctx, rebind(c.dl, q), args...)
}

func (c conn) query(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	return c.q.QueryContext(ctx, rebind(c.dl, q), args...)
}

func (c conn) queryRow(ctx context.Context, q string, args ...any) *sql.Row {
	return c.q.QueryRowContext(ctx, rebind(c.dl, q), args...)
}

func (d *DB) conn() conn { return conn{q: d.DB, dl: d.dialect} }

// InTx runs fn in a transaction, committing on nil error and rolling back
// otherwise.
func (d *DB) InTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// now is the clock used for timestamps (overridable in tests).
var now = contracts.Now

// NewID returns a new ULID string (time-ordered, monotonic within a process).
func NewID() string { return ulid.Make().String() }

// timeLayout is fixed width so TEXT comparison equals time comparison.
const timeLayout = "2006-01-02T15:04:05.000000000Z"

// EncodeTime formats t as fixed-width UTC text. The zero time encodes as "".
func EncodeTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(timeLayout)
}

// DecodeTime parses EncodeTime output ("" yields the zero time).
func DecodeTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(timeLayout, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("db: bad timestamp %q: %w", s, err)
	}
	return t.UTC(), nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nullStr(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

// Errors are *contracts.Error so API layers can map them to HTTP status.

func notFound(what, id string) error {
	return contracts.Errf(contracts.ErrNotFound, what+" "+id+" not found")
}

// IsNotFound reports whether err is a not_found contracts.Error.
func IsNotFound(err error) bool { return hasCode(err, contracts.ErrNotFound) }

// IsConflict reports whether err is a conflict contracts.Error.
func IsConflict(err error) bool { return hasCode(err, contracts.ErrConflict) }

func hasCode(err error, code contracts.ErrorCode) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == code
}

// mapErr converts constraint violations to contracts errors.
func mapErr(what string, err error) error {
	if err == nil {
		return nil
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		switch pg.Code {
		case "23505":
			return contracts.Errf(contracts.ErrConflict, what+": already exists")
		case "23503":
			return contracts.Errf(contracts.ErrInvalid, what+": referenced record does not exist")
		}
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "UNIQUE constraint failed"):
		return contracts.Errf(contracts.ErrConflict, what+": already exists")
	case strings.Contains(msg, "FOREIGN KEY constraint failed"):
		return contracts.Errf(contracts.ErrInvalid, what+": referenced record does not exist")
	}
	return fmt.Errorf("db: %s: %w", what, err)
}

// clampLimit bounds list sizes.
func clampLimit(n, def, maxN int) int {
	if n <= 0 {
		return def
	}
	return min(n, maxN)
}
