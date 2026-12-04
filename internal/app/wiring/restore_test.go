package wiring

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/apitest"
	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/config"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// buildAt builds and starts an app on stateDir/d (see build).
func buildAt(t *testing.T, stateDir string, d *db.DB) (*App, *fakeBroker) {
	t.Helper()
	c := config.Default()
	c.StateDir = stateDir
	c.Timezone = "UTC"
	c.App.Listeners = []config.Listener{{Service: "web", Address: "127.0.0.1:8443", TLS: config.TLSSelfSigned}}
	fb := &fakeBroker{FakeBroker: apitest.NewFakeBroker()}
	a, err := Build(context.Background(), Options{Config: c, DB: d, Broker: fb, Logger: quiet(), Version: "t1",
		WebUI: http.NotFoundHandler()})
	if err != nil {
		t.Fatal(err)
	}
	authenticate(t, a)
	ctx, cancel := context.WithCancel(context.Background())
	a.Start(ctx)
	t.Cleanup(func() {
		cancel()
		cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer ccancel()
		_ = a.Close(cctx)
	})
	return a, fb
}

func stageRestore(t *testing.T, stateDir string, arc []byte) {
	t.Helper()
	dir := filepath.Join(stateDir, "app", "restore")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, backup.PendingArchiveName), arc, 0o600)
	_ = os.WriteFile(filepath.Join(dir, backup.PendingMetaName),
		[]byte(`{"source":"usb/csd-config.zip","staged_at":"2026-01-02T03:04:05Z","secrets_skipped":true,"mode":"replace"}`), 0o600)
}

func eventTypes(t *testing.T, a *App) []string {
	t.Helper()
	p, err := a.Services.Events.Query(context.Background(), events.Query{Filter: events.Filter{Categories: []string{"backup"}}})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range p.Items {
		out = append(out, e.Type)
	}
	return out
}

func getLastRestore(t *testing.T, a *App) (int, backup.RestoreResult) {
	t.Helper()
	srv := httptest.NewServer(a.Handler)
	defer srv.Close()
	res, err := http.Get(srv.URL + "/api/v1/backup/last-restore")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var r backup.RestoreResult
	_ = json.NewDecoder(res.Body).Decode(&r)
	return res.StatusCode, r
}

func TestRestoreOnStart(t *testing.T) {
	// Source system with a user risk rule (policy section) and a macro.
	src, _, srcDB := build(t)
	ctx := context.Background()
	rr, _ := srcDB.Docs(db.TableRiskRules)
	if _, err := rr.Create(ctx, "no-reload", json.RawMessage(`{"name":"no-reload","pattern":"^reload","scope":"global","action":"block","enabled":true,"origin":"user"}`), true); err != nil {
		t.Fatal(err)
	}
	mr, _ := srcDB.Docs(db.TableMacros)
	if _, err := mr.Create(ctx, "show-ver", json.RawMessage(`{"steps":[]}`), true); err != nil {
		t.Fatal(err)
	}
	var arc bytes.Buffer
	if _, err := src.Services.Backup.Export(ctx, &arc, backup.ExportOptions{}); err != nil {
		t.Fatal(err)
	}

	// Target system: a macro that the replace-mode restore removes.
	state := t.TempDir()
	d := openDB(t)
	dm, _ := d.Docs(db.TableMacros)
	if _, err := dm.Create(ctx, "stale", json.RawMessage(`{}`), true); err != nil {
		t.Fatal(err)
	}
	stageRestore(t, state, arc.Bytes())
	a, fb := buildAt(t, state, d)

	if _, err := dm.GetByName(ctx, "stale"); !db.IsNotFound(err) {
		t.Fatalf("replace mode kept the stale macro: %v", err)
	}
	if _, err := dm.GetByName(ctx, "show-ver"); err != nil {
		t.Fatal("macro not restored:", err)
	}
	dr, _ := d.Docs(db.TableRiskRules)
	if _, err := dr.GetByName(ctx, "no-reload"); err != nil {
		t.Fatal("risk rule not restored:", err)
	}
	dir := filepath.Join(state, "app", "restore")
	ents, _ := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if slices.Contains(names, backup.PendingArchiveName) || slices.Contains(names, backup.PendingMetaName) || len(names) != 3 {
		t.Fatalf("restore dir: %v", names)
	}
	if got := eventTypes(t, a); !slices.Equal(got, []string{EventBackupRestored}) {
		t.Fatalf("events %v", got)
	}
	code, r := getLastRestore(t, a)
	if code != 200 || r.Status != backup.RestoreApplied || r.Source != "usb/csd-config.zip" || !r.PolicyRestored || !r.SecretsSkipped ||
		!strings.HasPrefix(r.Archive, "applied-") {
		t.Fatalf("%d %+v", code, r)
	}
	// The broker reloads the restored policy once reachable.
	deadline := time.Now().Add(5 * time.Second)
	for {
		fb.mu.Lock()
		n := fb.reloads
		fb.mu.Unlock()
		if n >= 2 { // start-up reload + the explicit reload after a policy restore
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("broker reloads = %d", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRestoreOnStartFailureDoesNotBlockStart(t *testing.T) {
	state := t.TempDir()
	stageRestore(t, state, []byte("not a zip"))
	a, _ := buildAt(t, state, openDB(t))
	if got := eventTypes(t, a); !slices.Equal(got, []string{EventBackupRestoreFailed}) {
		t.Fatalf("events %v", got)
	}
	code, r := getLastRestore(t, a)
	if code != 200 || r.Status != backup.RestoreFailed || r.Error == "" || !strings.HasPrefix(r.Archive, "failed-") {
		t.Fatalf("%d %+v", code, r)
	}
	// Next start: nothing pending, the result stays visible, no new event.
	a2, _ := buildAt(t, state, openDB(t))
	if got := eventTypes(t, a2); len(got) != 0 {
		t.Fatalf("events %v", got)
	}
	if code, r2 := getLastRestore(t, a2); code != 200 || r2.Archive != r.Archive {
		t.Fatalf("%d %+v", code, r2)
	}
}

func TestRestoreOnStartNothingPending(t *testing.T) {
	a, _, _ := build(t)
	if code, _ := getLastRestore(t, a); code != 404 {
		t.Fatal(code)
	}
	// Unusable restore dir: logged, start continues.
	f := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(f, nil, 0o600)
	if res := restorePending(context.Background(), a.Services.Backup, filepath.Join(f, "restore"), eventSink{}, slog.New(slog.DiscardHandler)); res != nil {
		t.Fatal(res)
	}
	if got := policySectionNames(); !slices.Equal(got, []string{"maintenance_windows", "redaction_rules", "risk_rules"}) {
		t.Fatal(got)
	}
}
