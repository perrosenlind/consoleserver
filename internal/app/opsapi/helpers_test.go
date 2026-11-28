package opsapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/app/diag"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var t0 = time.Date(2026, 11, 28, 9, 0, 0, 0, time.UTC)

// ---- backup fakes ----

type fakeSection struct {
	name string
	mu   sync.Mutex
	doc  map[string]string
}

func (f *fakeSection) Name() string { return f.name }
func (f *fakeSection) Export(context.Context) (json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return json.Marshal(f.doc)
}
func (f *fakeSection) Validate(data json.RawMessage) error {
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

func (fakeConsole) OpenConsoleLog(_ context.Context, _ diag.ConsoleLogSelector, _, _ time.Time) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader("login: admin\npassword=hunter2\n")), nil
}

type fakeLogs struct{ names []string }

func (f fakeLogs) AvailableLogs() []string { return f.names }

// ---- system fake ----

type fakeSystem struct {
	mu       sync.Mutex
	svcs     []agentclient.ServiceState
	err      error
	restarts []string
	power    []string
	ctxs     []context.Context
}

func (f *fakeSystem) SystemServices(ctx context.Context) ([]agentclient.ServiceState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctxs = append(f.ctxs, ctx)
	return f.svcs, f.err
}

func (f *fakeSystem) RestartService(ctx context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctxs = append(f.ctxs, ctx)
	if f.err == nil {
		f.restarts = append(f.restarts, name)
	}
	return f.err
}

func (f *fakeSystem) Reboot(ctx context.Context, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctxs = append(f.ctxs, ctx)
	if f.err == nil {
		f.power = append(f.power, "reboot:"+reason)
	}
	return f.err
}

func (f *fakeSystem) Shutdown(ctx context.Context, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ctxs = append(f.ctxs, ctx)
	if f.err == nil {
		f.power = append(f.power, "shutdown:"+reason)
	}
	return f.err
}

var _ SystemClient = (*agentclient.Client)(nil)

// ---- env ----

type env struct {
	t       *testing.T
	reg     *backup.Registry
	svc     *backup.Service
	secs    map[string]*fakeSection
	sys     *fakeSystem
	h       *Handler
	srv     http.Handler
	logs    *bytes.Buffer
	tmpDir  string
	diagDir string
}

func newEnv(t *testing.T, opts ...func(*Deps)) *env {
	t.Helper()
	e := &env{t: t, logs: &bytes.Buffer{}, secs: map[string]*fakeSection{}, sys: &fakeSystem{}}
	e.reg = backup.NewRegistry()
	for _, n := range []string{"settings", "devices", "storage"} {
		s := &fakeSection{name: n, doc: map[string]string{"a": n}}
		e.secs[n] = s
		if err := e.reg.Register(s); err != nil {
			t.Fatal(err)
		}
	}
	var err error
	e.svc, err = backup.New(backup.Config{Registry: e.reg, Transactor: fakeTransactor{}, ProductVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	red, err := diag.NewRuleRedactor([]contracts.RedactionRule{{ID: "r1", Pattern: `password=(\S+)`, Scope: "global", Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := diag.New(diag.Config{Providers: diag.Providers{Console: fakeConsole{}},
		Redactor: red, ProductVersion: "test", Now: func() time.Time { return t0 }})
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	e.tmpDir, e.diagDir = filepath.Join(root, "tmp"), filepath.Join(root, "files", "bundles")
	if err := mkdir(e.tmpDir); err != nil {
		t.Fatal(err)
	}
	d := Deps{Backup: e.svc, BackupRegistry: e.reg, SectionDescriptions: map[string]string{"settings": "General settings"},
		TempDir: e.tmpDir, Diag: b, BundleDir: e.diagDir,
		Pcaps: PcapListerFunc(func(context.Context) ([]PcapInfo, error) {
			return []PcapInfo{{ID: "pcap/a.pcap", Name: "a.pcap", Size: 10}}, nil
		}),
		Logs:   fakeLogs{[]string{"csd-app", "csd-agent"}},
		System: e.sys,
		Logger: slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:    func() time.Time { return t0 }}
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
		*r = *r.WithContext(authz.WithPrincipal(r.Context(), contracts.Principal{Name: "tester", Source: s}))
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
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	return w
}

// upload posts a multipart body with the given parts (name -> content).
func (e *env) upload(path string, parts [][2]string, opts ...reqOpt) *httptest.ResponseRecorder {
	e.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		if p[0] == "file" {
			fw, _ := mw.CreateFormFile("file", "backup.zip")
			_, _ = fw.Write([]byte(p[1]))
		} else {
			_ = mw.WriteField(p[0], p[1])
		}
	}
	_ = mw.Close()
	r := httptest.NewRequest(http.MethodPost, path, &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	return w
}

func errBody(t *testing.T, w *httptest.ResponseRecorder) *contracts.Error {
	t.Helper()
	var out struct {
		Error *contracts.Error `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Error == nil {
		t.Fatalf("no error envelope (%d): %s", w.Code, w.Body.String())
	}
	return out.Error
}

func wantErr(t *testing.T, w *httptest.ResponseRecorder, status int, code contracts.ErrorCode) *contracts.Error {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d want %d: %s", w.Code, status, w.Body.String())
	}
	e := errBody(t, w)
	if e.Code != code {
		t.Fatalf("code %s want %s: %s", e.Code, code, w.Body.String())
	}
	return e
}

type denyAll struct{}

func (denyAll) Allow(contracts.Principal, string, string) error {
	return contracts.Errf(contracts.ErrForbidden, "denied")
}

var errBoom = errors.New("boom")
