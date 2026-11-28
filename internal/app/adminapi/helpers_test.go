package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/app/diag"
	"github.com/perrosenlind/consoleserver/internal/app/secrets"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func fastKDF() secrets.KDFParams {
	return secrets.KDFParams{Alg: "argon2id", Time: 1, MemoryKiB: 8, Threads: 1}
}

func openVault(t *testing.T) *secrets.Vault {
	t.Helper()
	v, err := secrets.Open(filepath.Join(t.TempDir(), "vault"), secrets.Options{KDF: fastKDF(), ExportKDF: fastKDF()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.Close() })
	return v
}

// ---- backup fakes ----

type fakeSection struct {
	name      string
	mu        sync.Mutex
	doc       map[string]string
	failValid bool
}

func (f *fakeSection) Name() string { return f.name }
func (f *fakeSection) Export(context.Context) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return json.Marshal(f.doc)
}
func (f *fakeSection) Validate(data json.RawMessage) error {
	if f.failValid {
		return errors.New("invalid section")
	}
	var m map[string]string
	return json.Unmarshal(data, &m)
}
func (f *fakeSection) Import(_ context.Context, data json.RawMessage, mode backup.Mode) error {
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if mode == backup.ModeReplace {
		f.doc = map[string]string{}
	}
	for k, v := range m {
		f.doc[k] = v
	}
	return nil
}

type fakeTx struct{}

func (fakeTx) Commit() error   { return nil }
func (fakeTx) Rollback() error { return nil }

type fakeTransactor struct{}

func (fakeTransactor) Begin(ctx context.Context) (context.Context, backup.Tx, error) {
	return ctx, fakeTx{}, nil
}

// ---- diag fakes ----

type fakeConsole struct{}

func (fakeConsole) OpenConsoleLog(_ context.Context, sel diag.ConsoleLogSelector, _, _ time.Time) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader("login: admin\npassword=hunter2\n")), nil
}

type fakeEvents struct{}

func (fakeEvents) Events(_ context.Context, from, _ time.Time, fn func(contracts.Event) error) error {
	return fn(contracts.Event{ID: "ev1", Type: "test", Category: "system", TS: from.Add(time.Second)})
}

// ---- env ----

type env struct {
	t       *testing.T
	vault   *secrets.Vault
	reg     *backup.Registry
	secs    map[string]*fakeSection
	h       *Handler
	srv     http.Handler
	logs    *bytes.Buffer
	bodies  *bytes.Buffer // every response body
	bkDir   string
	diagDir string
	refs    map[string][]string
}

type refMap struct{ e *env }

func (r refMap) SecretRefs(_ context.Context, id string) ([]string, error) {
	if r.e.refs[id] != nil && r.e.refs[id][0] == "ERR" {
		return nil, errors.New("refs down")
	}
	return r.e.refs[id], nil
}

var t0 = time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)

type envOpt func(*Deps)

func newEnv(t *testing.T, opts ...envOpt) *env {
	t.Helper()
	e := &env{t: t, logs: &bytes.Buffer{}, bodies: &bytes.Buffer{}, secs: map[string]*fakeSection{}, refs: map[string][]string{}}
	e.vault = openVault(t)
	e.reg = backup.NewRegistry()
	for _, n := range []string{"settings", "devices", "bookmarks"} {
		s := &fakeSection{name: n, doc: map[string]string{"a": n}}
		e.secs[n] = s
		if err := e.reg.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	svc, err := backup.New(backup.Config{Registry: e.reg, Transactor: fakeTransactor{}, ProductVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	red, err := diag.NewRuleRedactor([]contracts.RedactionRule{{ID: "r1", Pattern: `password=(\S+)`, Scope: "global", Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := diag.New(diag.Config{Providers: diag.Providers{Console: fakeConsole{}, Events: fakeEvents{}},
		Redactor: red, ProductVersion: "test", Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	e.bkDir, e.diagDir = filepath.Join(root, "backups"), filepath.Join(root, "files", "bundles")
	d := Deps{Secrets: e.vault, SecretRefs: refMap{e}, Backup: svc, BackupRegistry: e.reg, BackupDir: e.bkDir,
		Diag: b, BundleDir: e.diagDir, Logger: slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now: func() time.Time { return t0 }}
	for _, o := range opts {
		o(&d)
	}
	e.h, err = New(d)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	e.h.Register(mux)
	e.srv = mux
	return e
}

type reqOpt func(*http.Request)

func asSource(s contracts.Source) reqOpt {
	return func(r *http.Request) {
		*r = *r.WithContext(authz.WithPrincipal(r.Context(), contracts.Principal{Name: "anonymous", Source: s}))
	}
}

func withHeader(k, v string) reqOpt { return func(r *http.Request) { r.Header.Set(k, v) } }

func (e *env) do(method, path string, body any, opts ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	case []byte:
		rd = bytes.NewReader(b)
	default:
		j, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(j)
	}
	r := httptest.NewRequest(method, path, rd)
	if rd != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	r = r.WithContext(authz.WithPrincipal(r.Context(), contracts.Principal{Name: "anonymous", Source: contracts.SourceREST}))
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	e.bodies.Write(w.Body.Bytes())
	for k, vs := range w.Header() {
		e.bodies.WriteString(k + ": " + strings.Join(vs, ",") + "\n")
	}
	return w
}

func (e *env) expect(w *httptest.ResponseRecorder, status int, code contracts.ErrorCode) map[string]any {
	e.t.Helper()
	if w.Code != status {
		e.t.Fatalf("status %d want %d: %s", w.Code, status, w.Body.String())
	}
	var out map[string]any
	if w.Body.Len() > 0 && strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			e.t.Fatalf("bad json: %v: %s", err, w.Body.String())
		}
	}
	if code != "" {
		er, _ := out["error"].(map[string]any)
		if er == nil || er["code"] != string(code) {
			e.t.Fatalf("want error %s, got %s", code, w.Body.String())
		}
	}
	return out
}

func errDetails(m map[string]any) map[string]any {
	er, _ := m["error"].(map[string]any)
	d, _ := er["details"].(map[string]any)
	return d
}
