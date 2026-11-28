package system

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/bundle"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// seqRand is a deterministic Rand: 0x00, 0x01, 0x02, ...
type seqRand struct {
	mu sync.Mutex
	n  byte
}

func (r *seqRand) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range p {
		p[i] = r.n
		r.n++
	}
	return len(p), nil
}

type failRand struct{}

func (failRand) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

type env struct {
	t      *testing.T
	svc    *Service
	run    *systest.Runner
	fs     *systest.FS
	clock  *systest.Clock
	root   string // OSTree root
	locked map[string]bool
	mu     sync.Mutex
	mux    *http.ServeMux
	// bundle staging
	trustDir string
	free     int64
	runtimes map[string]string // LookPath results
	sk       *bundle.SecretKey // trusted signing key (see key())
}

// cmdHandler dispatches on the full command line (prefix match, longest first).
type cmdHandler struct {
	mu    sync.Mutex
	rules []rule
}

type rule struct {
	prefix string
	h      systest.Handler
}

func (c *cmdHandler) on(prefix string, h systest.Handler) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rules = append([]rule{{prefix, h}}, c.rules...)
}

func (c *cmdHandler) handle(cmd sys.Cmd) (sys.Result, error) {
	line := strings.Join(cmd.Argv(), " ")
	c.mu.Lock()
	var best *rule
	for i := range c.rules {
		r := &c.rules[i]
		if strings.HasPrefix(line, r.prefix) && (best == nil || len(r.prefix) > len(best.prefix)) {
			best = r
		}
	}
	c.mu.Unlock()
	if best == nil {
		return sys.Result{}, nil
	}
	return best.h(cmd)
}

func newEnv(t *testing.T, mod ...func(*Config)) (*env, *cmdHandler) {
	t.Helper()
	e := &env{t: t, run: systest.NewRunner(), fs: systest.NewFS(), clock: systest.NewClock(), root: t.TempDir(), locked: map[string]bool{}}
	ch := &cmdHandler{}
	e.run.Default = ch.handle
	// Nothing mounted by default.
	ch.on("findmnt", systest.Fail(1, ""))
	e.fs.Set("/proc/sys/kernel/random/boot_id", "boot-1\n")
	e.fs.Set("/proc/uptime", "1234.56 789.00\n")
	e.trustDir = filepath.Join(e.root, "trusted-keys")
	e.free = 1 << 40
	e.runtimes = map[string]string{}
	cfg := Config{Owner: "csd:csd", OwnerUID: 990, OwnerGID: 990, TrustDir: e.trustDir, Arch: "linux/arm64",
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	for _, m := range mod {
		m(&cfg)
	}
	svc, err := New(cfg, Deps{Runner: e.run, FS: e.fs, Tree: OSTree{Root: e.root}, Clock: e.clock, Rand: &seqRand{},
		LockHeld: func(p string) (bool, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			return e.locked[p], nil
		},
		FreeBytes: func(string) (int64, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			return e.free, nil
		},
		LookPath: func(n string) (string, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			if p, ok := e.runtimes[n]; ok {
				return p, nil
			}
			return "", os.ErrNotExist
		}})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	e.mux = http.NewServeMux()
	svc.Register(e.mux, httpx.AllowAll)
	t.Cleanup(svc.Close)
	return e, ch
}

// lines returns the recorded command lines.
func (e *env) lines() []string { return e.run.CommandLines() }

func (e *env) hasLine(want string) bool {
	for _, l := range e.lines() {
		if l == want {
			return true
		}
	}
	return false
}

func (e *env) requireLine(want string) {
	e.t.Helper()
	if !e.hasLine(want) {
		e.t.Fatalf("missing command line\n  %s\ngot:\n  %s", want, strings.Join(e.lines(), "\n  "))
	}
}

func (e *env) do(method, target string, body any) *httptest.ResponseRecorder {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		if s, ok := body.(string); ok {
			rd = strings.NewReader(s)
		} else {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
	}
	req := httptest.NewRequest(method, target, rd)
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	return rec
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return v
}

func errCode(err error) contracts.ErrorCode { return httpx.AsError(err).Code }

func wantCode(t *testing.T, err error, code contracts.ErrorCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("want %s, got nil", code)
	}
	if c := errCode(err); c != code {
		t.Fatalf("want %s, got %s (%v)", code, c, err)
	}
}

// waitJob polls the job manager (advancing the fake clock) until the job leaves running.
func (e *env) waitJob(id string) *Job {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		j, err := e.svc.jobs.get(context.Background(), id)
		if err != nil {
			e.t.Fatal(err)
		}
		if j.State != JobRunning {
			return j
		}
		if e.clock.Waiters() > 0 {
			e.clock.Advance(e.svc.cfg.JobPoll)
		}
		time.Sleep(time.Millisecond)
	}
	e.t.Fatalf("job %s did not finish", id)
	return nil
}

// writeTree creates files below root (OSTree root + p).
func writeTree(t *testing.T, root string, files map[string]string, mode os.FileMode) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), mode); err != nil {
			t.Fatal(err)
		}
	}
}

// unitShow returns a handler answering `systemctl show` of a job unit with
// the given sequence of states (the last one repeats).
func unitShow(states ...string) systest.Handler {
	var mu sync.Mutex
	i := 0
	return func(sys.Cmd) (sys.Result, error) {
		mu.Lock()
		defer mu.Unlock()
		s := states[min(i, len(states)-1)]
		i++
		return sys.Result{Stdout: []byte(s)}, nil
	}
}

const (
	showRunning = "LoadState=loaded\nActiveState=active\nSubState=running\nResult=success\nExecMainStatus=0\n"
	showOK      = "LoadState=loaded\nActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\n"
	showFailed  = "LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\nExecMainStatus=1\n"
)
