//go:build postgres

package db

// Run with: CSD_TEST_PG_DSN=postgres://user:pass@127.0.0.1:5432/csdtest go test -tags postgres ./internal/db/
// Each test runs in a fresh schema that is dropped afterwards.

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"
)

func openPG(t *testing.T) *DB {
	t.Helper()
	dsn := os.Getenv("CSD_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("CSD_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("csdtest_%d", time.Now().UnixNano())
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	d, err := Open(ctx, Options{Driver: "postgres", DSN: u.String()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestPostgresSuite(t *testing.T) {
	d := openPG(t)
	if d.Dialect() != Postgres {
		t.Fatal(d.Dialect())
	}
	runSuite(t, d)
}

func TestPostgresConcurrentMigrate(t *testing.T) {
	d := openPG(t)
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- d.Migrate(context.Background()) }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}
