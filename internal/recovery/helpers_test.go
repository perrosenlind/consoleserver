package recovery

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeRunner returns scripted output per command line prefix and records every call.
type fakeRunner struct {
	mu    sync.Mutex
	calls []string
	resp  map[string]fakeResp // key: "name arg1 arg2..." prefix match, longest wins
	paths map[string]bool
}

type fakeResp struct {
	out string
	err error
}

func newFakeRunner() *fakeRunner {
	return &fakeRunner{resp: map[string]fakeResp{}, paths: map[string]bool{}}
}

func (f *fakeRunner) on(prefix, out string, err error) { f.resp[prefix] = fakeResp{out, err} }

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, line)
	best, bestLen := fakeResp{}, -1
	for p, r := range f.resp {
		if strings.HasPrefix(line, p) && len(p) > bestLen {
			best, bestLen = r, len(p)
		}
	}
	return []byte(best.out), best.err
}

func (f *fakeRunner) LookPath(name string) bool { return f.paths[name] }

func (f *fakeRunner) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeRunner) called(prefix string) bool {
	for _, c := range f.Calls() {
		if strings.HasPrefix(c, prefix) {
			return true
		}
	}
	return false
}

var errFake = errors.New("exit status 1")

type testEnv struct {
	t      *testing.T
	root   string
	runner *fakeRunner
	srv    *Server
	after  []func()
	mu     sync.Mutex
}

func newTestEnv(t *testing.T, mode bool) *testEnv {
	t.Helper()
	e := &testEnv{t: t, root: t.TempDir(), runner: newFakeRunner()}
	for _, d := range []string{"etc/csd", "var/lib/csd/db", "var/lib/csd/watchdog", "var/lib/csd/backups", "usr/lib/csd/1.0.0", "usr/lib/csd/1.1.0", "proc"} {
		os.MkdirAll(filepath.Join(e.root, d), 0o755)
	}
	os.WriteFile(filepath.Join(e.root, "etc/csd/csd.yaml"), []byte("app:\n  listeners:\n    - {service: web, address: \"192.0.2.10:443\", tls: self-signed}\n"), 0o640)
	os.WriteFile(filepath.Join(e.root, "var/lib/csd/db/csd.db"), []byte("current-db"), 0o640)
	os.Symlink("1.1.0", filepath.Join(e.root, "usr/lib/csd/current"))
	os.Symlink("1.0.0", filepath.Join(e.root, "usr/lib/csd/previous"))
	os.WriteFile(filepath.Join(e.root, "proc/meminfo"), []byte("MemTotal:  944000 kB\nMemFree: 1 kB\nMemAvailable:  500000 kB\nbad\nX: y kB\n"), 0o644)
	opt := Options{Root: e.root, Mode: mode, Runner: e.runner, RevertAfter: time.Minute, AgentAddr: "127.0.0.1:1",
		Now:   func() time.Time { return time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC) },
		After: func(d time.Duration, f func()) { e.mu.Lock(); e.after = append(e.after, f); e.mu.Unlock() }}
	ls := ListenAddrs(DefaultListen, mode, "192.0.2.10")
	s, err := New(opt, ls)
	if err != nil {
		t.Fatal(err)
	}
	e.srv = s
	return e
}

func (e *testEnv) runAfter() {
	e.mu.Lock()
	fs := e.after
	e.after = nil
	e.mu.Unlock()
	for _, f := range fs {
		f()
	}
}

func (e *testEnv) get(path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", "http://127.0.0.1:8080"+path, nil)
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func (e *testEnv) post(form url.Values) *httptest.ResponseRecorder {
	if form.Get("csrf") == "" {
		form.Set("csrf", e.srv.csrf)
	}
	req := httptest.NewRequest("POST", "http://127.0.0.1:8080/action", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	return rec
}

// makeBackup writes a tar.gz with the given entries into the backups dir.
func (e *testEnv) makeBackup(name string, entries []tar.Header, bodies map[string]string) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range entries {
		h := h
		if b, ok := bodies[h.Name]; ok {
			h.Size = int64(len(b))
		}
		if h.Mode == 0 {
			h.Mode = 0o640
		}
		tw.WriteHeader(&h)
		if b, ok := bodies[h.Name]; ok {
			tw.Write([]byte(b))
		}
	}
	tw.Close()
	gz.Close()
	os.WriteFile(filepath.Join(e.root, "var/lib/csd/backups", name), buf.Bytes(), 0o600)
}

var _ = http.StatusOK
