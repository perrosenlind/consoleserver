package db

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Migration is one schema version. Files are named NNNN_name.sql (portable)
// with optional dialect overrides NNNN_name.sqlite.sql / NNNN_name.postgres.sql
// that replace the portable file for that dialect.
type Migration struct {
	Version int
	Name    string
	SQL     string
}

var migName = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+?)(?:\.(sqlite|postgres))?\.sql$`)

// pgLockKey is the advisory lock key serialising postgres migrators.
const pgLockKey = 0x637364 // "csd"

// Migrations returns the ordered migrations for dialect.
func Migrations(dl Dialect) ([]Migration, error) {
	return loadMigrations(migrationFS, "migrations", dl)
}

func loadMigrations(fsys fs.FS, dir string, dl Dialect) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	type pick struct {
		m        Migration
		specific bool
	}
	byVer := map[int]pick{}
	for _, e := range entries {
		m := migName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("db: bad migration file name %q", e.Name())
		}
		if m[3] != "" && Dialect(m[3]) != dl {
			continue
		}
		v, _ := strconv.Atoi(m[1])
		data, err := fs.ReadFile(fsys, dir+"/"+e.Name())
		if err != nil {
			return nil, err
		}
		cur, ok := byVer[v]
		specific := m[3] != ""
		switch {
		case !ok, specific && !cur.specific:
			byVer[v] = pick{Migration{Version: v, Name: m[2], SQL: string(data)}, specific}
		case specific == cur.specific:
			return nil, fmt.Errorf("db: duplicate migration version %04d", v)
		}
	}
	out := make([]Migration, 0, len(byVer))
	for _, p := range byVer {
		out = append(out, p.m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	for i, m := range out {
		if m.Version != i+1 {
			return nil, fmt.Errorf("db: migration versions must be contiguous from 1; missing %04d", i+1)
		}
	}
	return out, nil
}

// splitStatements splits a migration on ';' at end of line. Statements must
// not contain a line ending in ';' internally.
func splitStatements(sqlText string) []string {
	var out []string
	var cur strings.Builder
	for line := range strings.SplitSeq(sqlText, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "--") || (trim == "" && cur.Len() == 0) {
			continue
		}
		cur.WriteString(line)
		cur.WriteByte('\n')
		if strings.HasSuffix(trim, ";") {
			if s := strings.TrimSpace(cur.String()); s != ";" {
				out = append(out, strings.TrimSuffix(s, ";"))
			}
			cur.Reset()
		}
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		out = append(out, s)
	}
	return out
}

// Migrate applies all pending embedded migrations, each in its own
// transaction. It is idempotent and safe against concurrent migrators.
func (d *DB) Migrate(ctx context.Context) error {
	ms, err := Migrations(d.dialect)
	if err != nil {
		return err
	}
	return d.migrate(ctx, ms)
}

func (d *DB) migrate(ctx context.Context, ms []Migration) error {
	for _, m := range ms {
		if err := d.applyOne(ctx, m, len(ms)); err != nil {
			return fmt.Errorf("db: migration %04d_%s: %w", m.Version, m.Name, err)
		}
	}
	return nil
}

func (d *DB) applyOne(ctx context.Context, m Migration, latest int) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after commit
	c := conn{q: tx, dl: d.dialect}
	if d.dialect == Postgres {
		if _, err := c.exec(ctx, "SELECT pg_advisory_xact_lock(?)", int64(pgLockKey)); err != nil {
			return err
		}
	}
	if _, err := c.exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version INTEGER PRIMARY KEY,
		name TEXT NOT NULL,
		applied_at TEXT NOT NULL)`); err != nil {
		return err
	}
	var maxV int
	if err := c.queryRow(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&maxV); err != nil {
		return err
	}
	if maxV > latest {
		return fmt.Errorf("database schema version %d is newer than this binary (%d)", maxV, latest)
	}
	var n int
	if err := c.queryRow(ctx, "SELECT COUNT(*) FROM schema_migrations WHERE version = ?", m.Version).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return tx.Commit()
	}
	for _, stmt := range splitStatements(m.SQL) {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("%w\nstatement: %s", err, stmt)
		}
	}
	if _, err := c.exec(ctx, "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
		m.Version, m.Name, EncodeTime(now())); err != nil {
		return err
	}
	return tx.Commit()
}

// SchemaVersion returns the highest applied migration version (0 if none).
func (d *DB) SchemaVersion(ctx context.Context) (int, error) {
	var v int
	err := d.conn().queryRow(ctx, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations").Scan(&v)
	return v, err
}
