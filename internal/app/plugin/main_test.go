package plugin

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Guest modules built once by TestMain (nil when the Go wasm build fails,
// in which case tests needing them are skipped).
var (
	helloWasm   []byte
	ksWasm      []byte
	sharedCache string
	buildErr    error
)

func TestMain(m *testing.M) {
	tmp, err := os.MkdirTemp("", "csd-plugin-test-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	sharedCache = filepath.Join(tmp, "cache")
	helloWasm, buildErr = buildGuest(tmp, "../../../plugins/examples/hello-fingerprinter")
	if buildErr == nil {
		ksWasm, buildErr = buildGuest(tmp, "./testdata/kitchensink")
	}
	if buildErr != nil {
		fmt.Fprintln(os.Stderr, "wasm guest build failed; guest tests will be skipped:", buildErr)
	}
	code := m.Run()
	os.RemoveAll(tmp)
	os.Exit(code)
}

func buildGuest(tmp, pkg string) ([]byte, error) {
	out := filepath.Join(tmp, filepath.Base(pkg)+".wasm")
	cmd := exec.Command(goBin(), "build", "-buildmode=c-shared", "-trimpath", "-o", out, pkg)
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%v: %s", err, stderr.String())
	}
	return os.ReadFile(out)
}

func goBin() string {
	p := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return "go"
}

func needGuests(t *testing.T) {
	t.Helper()
	if buildErr != nil || ksWasm == nil {
		t.Skip("wasm guests unavailable:", buildErr)
	}
}

// ---- fakes ---------------------------------------------------------------------

type fakeSerial struct {
	mu      sync.Mutex
	buf     map[string][]byte
	sent    []sentTX
	sendErr error
	readErr error
}

type sentTX struct {
	Session string
	Data    string
	P       contracts.Principal
}

func (f *fakeSerial) ReadBuffer(_ context.Context, id string, from uint64, max int) ([]byte, uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readErr != nil {
		return nil, 0, f.readErr
	}
	b := f.buf[id]
	return b, uint64(len(b)), nil
}

func (f *fakeSerial) Send(_ context.Context, id string, data []byte, p contracts.Principal) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sendErr != nil {
		return f.sendErr
	}
	f.sent = append(f.sent, sentTX{id, string(data), p})
	return nil
}

func (f *fakeSerial) Sent() []sentTX {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sentTX(nil), f.sent...)
}

type fakeSecrets map[string]string

func (f fakeSecrets) Resolve(_ context.Context, name string) ([]byte, error) {
	v, ok := f[name]
	if !ok {
		return nil, contracts.Errf(contracts.ErrNotFound, "no secret")
	}
	return []byte(v), nil
}

type fakeEvents struct {
	mu  sync.Mutex
	evs []contracts.Event
	err error
}

func (f *fakeEvents) Publish(_ context.Context, ev contracts.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.evs = append(f.evs, ev)
	return nil
}

func (f *fakeEvents) ByType(t string) []contracts.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []contracts.Event
	for _, e := range f.evs {
		if e.Type == t {
			out = append(out, e)
		}
	}
	return out
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// testEnv bundles an engine with fakes.
type testEnv struct {
	e       *Engine
	serial  *fakeSerial
	secrets fakeSecrets
	events  *fakeEvents
	files   string
}

func newTestEnv(t *testing.T, cfg EngineConfig) *testEnv {
	t.Helper()
	env := &testEnv{serial: &fakeSerial{buf: map[string][]byte{}}, secrets: fakeSecrets{"tacacs": "s3cr3t"},
		events: &fakeEvents{}, files: t.TempDir()}
	if cfg.CacheDir == "" {
		cfg.CacheDir = sharedCache
	}
	e, err := NewEngine(cfg, HostServices{Serial: env.serial, Secrets: env.secrets, Events: env.events,
		FileRoot: env.files, Logger: quietLogger()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.Close(context.Background()) })
	env.e = e
	return env
}

// testManifest returns a valid manifest for entry plugin.wasm.
func testManifest(id string, eps ...ExtensionPoint) *Manifest {
	if len(eps) == 0 {
		eps = []ExtensionPoint{EPFingerprinter}
	}
	m := &Manifest{ID: id, Name: id, Version: "1.0.0", APIVersion: 1, Entry: "plugin.wasm", ExtensionPoints: eps}
	m.Capabilities.MCPExpose = m.Has(EPMCPTools)
	if err := m.Validate(); err != nil {
		panic(err)
	}
	return m
}

// loadWasm writes wasm into a temp plugin dir and loads it.
func (env *testEnv) load(t *testing.T, wasm []byte, m *Manifest, grants Capabilities) *Loaded {
	t.Helper()
	l, err := env.tryLoad(t, wasm, m, grants)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func (env *testEnv) tryLoad(t *testing.T, wasm []byte, m *Manifest, grants Capabilities) (*Loaded, error) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "plugin.wasm"), wasm, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, d := range m.Data {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(dir, d)), 0o755)
		_ = os.WriteFile(filepath.Join(dir, d), []byte("data:"+d), 0o644)
	}
	l, err := env.e.Load(context.Background(), m, dir, t.TempDir(), grants)
	if l != nil {
		t.Cleanup(func() { _ = l.Close(context.Background()) })
	}
	return l, err
}
