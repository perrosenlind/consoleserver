package netapi

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/files"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type recReq struct {
	Method, Path, RawPath string
	Query                 map[string][]string
	Header                http.Header
	Body                  []byte
}

func (r recReq) jsonBody(t *testing.T) map[string]any {
	t.Helper()
	m := map[string]any{}
	if len(r.Body) > 0 {
		if err := json.Unmarshal(r.Body, &m); err != nil {
			t.Fatalf("body %q: %v", r.Body, err)
		}
	}
	return m
}

// fakeAgent records every request and answers from handlers keyed by
// "METHOD /path"; unknown routes echo {"ok":true}.
type fakeAgent struct {
	mu       sync.Mutex
	reqs     []recReq
	handlers map[string]http.HandlerFunc
}

func (f *fakeAgent) on(key string, h http.HandlerFunc) { f.handlers[key] = h }

func (f *fakeAgent) last(t *testing.T) recReq {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) == 0 {
		t.Fatal("agent received no request")
	}
	return f.reqs[len(f.reqs)-1]
}

func (f *fakeAgent) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

func (f *fakeAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.reqs = append(f.reqs, recReq{r.Method, r.URL.Path, r.URL.RawPath, r.URL.Query(), r.Header.Clone(), b})
	h := f.handlers[r.Method+" "+r.URL.Path]
	f.mu.Unlock()
	if h != nil {
		h(w, r)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": r.URL.Path})
}

func writeJSON(w http.ResponseWriter, st int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(st)
	_ = json.NewEncoder(w).Encode(v)
}

func agentErr(st int, code contracts.ErrorCode, msg string, details map[string]any) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, st, map[string]any{"error": &contracts.Error{Code: code, Message: msg, Details: details}})
	}
}

type env struct {
	agent *fakeAgent
	srv   *httptest.Server
	h     *Handler
	mux   *http.ServeMux
	files *files.Manager
	logs  *fakeLogs
}

type fakeLogs struct {
	text     string
	err      error
	id       string
	from, to time.Time
	format   string
}

func (l *fakeLogs) ExportLog(_ context.Context, id string, from, to time.Time, format string) (io.ReadCloser, string, error) {
	l.id, l.from, l.to, l.format = id, from, to, format
	if l.err != nil {
		return nil, "", l.err
	}
	return io.NopCloser(strings.NewReader(l.text)), "text/plain", nil
}

func newEnv(t *testing.T, mod func(*Deps)) *env {
	t.Helper()
	fa := &fakeAgent{handlers: map[string]http.HandlerFunc{}}
	srv := httptest.NewServer(fa)
	t.Cleanup(srv.Close)
	c, err := agentclient.New(srv.URL, nil, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	fm, err := files.New(files.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	logs := &fakeLogs{}
	d := Deps{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Agent: c, Files: fm, Logs: logs, Now: func() time.Time { return time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC) }}
	if mod != nil {
		mod(&d)
	}
	h, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	return &env{agent: fa, srv: srv, h: h, mux: mux, files: fm, logs: logs}
}

var testPrincipal = contracts.Principal{Name: "anonymous", Source: contracts.SourceREST, ClientID: "c-1", Remote: "192.0.2.50:41000"}

// do serves one request through the mux with the test principal.
func (e *env) do(method, target, body string, hdr ...string) *httptest.ResponseRecorder {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, target, rd)
	r.RemoteAddr = testPrincipal.Remote
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	r = r.WithContext(authz.WithPrincipal(r.Context(), testPrincipal))
	w := httptest.NewRecorder()
	e.mux.ServeHTTP(w, r)
	return w
}

func decodeErr(t *testing.T, w *httptest.ResponseRecorder) *contracts.Error {
	t.Helper()
	var envl struct {
		Error *contracts.Error `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envl); err != nil || envl.Error == nil {
		t.Fatalf("no error envelope (%d): %s", w.Code, w.Body.String())
	}
	return envl.Error
}

func readTestdata(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../pcapconv/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
