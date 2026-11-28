package settingsapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

type fakeApplier struct {
	mu    sync.Mutex
	calls [][]Listener
	err   error
}

func (f *fakeApplier) ApplyListeners(_ context.Context, ls []Listener) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, ls)
	return f.err
}

func (f *fakeApplier) last() []Listener {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.calls) == 0 {
		return nil
	}
	return f.calls[len(f.calls)-1]
}

type fakeTimer struct {
	mu      sync.Mutex
	d       time.Duration
	f       func()
	stopped bool
}

func (t *fakeTimer) Stop() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	was := !t.stopped
	t.stopped = true
	return was
}

type fakeClock struct {
	mu     sync.Mutex
	timers []*fakeTimer
}

func (c *fakeClock) AfterFunc(d time.Duration, f func()) Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{d: d, f: f}
	c.timers = append(c.timers, t)
	return t
}

func (c *fakeClock) lastTimer() *fakeTimer {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.timers) == 0 {
		return nil
	}
	return c.timers[len(c.timers)-1]
}

type fakeSecrets struct {
	mu                sync.Mutex
	name, kind, value string
	err               error
}

func (s *fakeSecrets) PutSecret(_ context.Context, name, kind string, value []byte) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return "", s.err
	}
	s.name, s.kind, s.value = name, kind, string(value)
	return "sec-01", nil
}

type fakeAdapters map[string]bool

func (f fakeAdapters) GetAdapter(_ context.Context, id string) (contracts.Adapter, error) {
	if id == "boom" {
		return contracts.Adapter{}, errors.New("db down")
	}
	if !f[id] {
		return contracts.Adapter{}, contracts.Errf(contracts.ErrNotFound, "adapter not found")
	}
	return contracts.Adapter{ID: id}, nil
}

type fakeReloader struct {
	n   int
	err error
}

func (f *fakeReloader) ReloadSerialOverIP(context.Context) error { f.n++; return f.err }

var fixedNow = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

type env struct {
	t     *testing.T
	h     *Handler
	mux   *http.ServeMux
	db    *db.DB
	clock *fakeClock
}

func openDB(t *testing.T) *db.DB {
	t.Helper()
	d, err := db.Open(context.Background(), db.Options{DSN: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func newEnv(t *testing.T, mut func(*Deps)) *env {
	t.Helper()
	d := openDB(t)
	clk := &fakeClock{}
	deps := Deps{DB: d, Now: func() time.Time { return fixedNow }, AfterFunc: clk.AfterFunc,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if mut != nil {
		mut(&deps)
	}
	h, err := New(deps)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.Close)
	mux := http.NewServeMux()
	h.Register(mux)
	return &env{t: t, h: h, mux: mux, db: d, clock: clk}
}

type resp struct {
	code int
	body []byte
}

func (r resp) decode(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.body, v); err != nil {
		t.Fatalf("decode %q: %v", r.body, err)
	}
}

func (r resp) errCode(t *testing.T) string {
	t.Helper()
	var e struct {
		Error contracts.Error `json:"error"`
	}
	r.decode(t, &e)
	return string(e.Error.Code)
}

// do sends a JSON request; local (if non-empty) is set as the server's
// local address.
func (e *env) do(method, path string, body any, local string) resp {
	e.t.Helper()
	var rd io.Reader = http.NoBody
	switch b := body.(type) {
	case nil:
	case string:
		rd = bytes.NewBufferString(b)
	default:
		j, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(j)
	}
	req := httptest.NewRequest(method, path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if local != "" {
		addr, err := net.ResolveTCPAddr("tcp", local)
		if err != nil {
			e.t.Fatal(err)
		}
		req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, addr))
	}
	return e.serve(req)
}

func (e *env) serve(req *http.Request) resp {
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return resp{code: rec.Code, body: rec.Body.Bytes()}
}

func denyAll() authz.Authorizer {
	return authz.Func(func(contracts.Principal, string, string) error {
		return contracts.Errf(contracts.ErrForbidden, "denied")
	})
}

func TestNewRequiresDB(t *testing.T) {
	if _, err := New(Deps{}); err == nil {
		t.Fatal("want error")
	}
	// defaults are filled in
	h, err := New(Deps{DB: openDB(t)})
	if err != nil {
		t.Fatal(err)
	}
	if h.d.RevertAfter != DefaultRevertAfter || h.d.Now == nil || h.d.AfterFunc == nil || h.d.DefaultTimezone != "UTC" {
		t.Fatalf("defaults not applied: %+v", h.d)
	}
	tm := h.d.AfterFunc(time.Hour, func() {})
	if !tm.Stop() {
		t.Fatal("real timer stop")
	}
	h.Close()
}

func TestSoIPKey(t *testing.T) {
	if got := SoIPKey("A1"); got != "adapters.A1.serial_over_ip" {
		t.Fatal(got)
	}
}

func TestEveryRouteChecksAuthz(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.Authz = denyAll() })
	routes := []struct{ m, p string }{
		{"GET", "/api/v1/settings/listeners"}, {"PUT", "/api/v1/settings/listeners"},
		{"GET", "/api/v1/settings/listeners/pending"}, {"POST", "/api/v1/settings/listeners/confirm"},
		{"POST", "/api/v1/settings/listeners/revert"},
		{"POST", "/api/v1/settings/tls/upload"}, {"GET", "/api/v1/settings/acme"}, {"PUT", "/api/v1/settings/acme"},
		{"GET", "/api/v1/settings/general"}, {"PUT", "/api/v1/settings/general"},
		{"GET", "/api/v1/adapters/a1/serial-over-ip"}, {"PUT", "/api/v1/adapters/a1/serial-over-ip"},
	}
	for _, k := range []string{"ssh", "telnet"} {
		b := "/api/v1/profiles/" + k
		routes = append(routes, struct{ m, p string }{"GET", b}, struct{ m, p string }{"POST", b},
			struct{ m, p string }{"GET", b + "/x"}, struct{ m, p string }{"PUT", b + "/x"},
			struct{ m, p string }{"PATCH", b + "/x"}, struct{ m, p string }{"DELETE", b + "/x"})
	}
	for _, rt := range routes {
		if r := e.do(rt.m, rt.p, "{}", ""); r.code != http.StatusForbidden {
			t.Errorf("%s %s: got %d", rt.m, rt.p, r.code)
		}
	}
}
