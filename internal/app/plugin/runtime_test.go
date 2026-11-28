package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func shortManifest(id string, timeout time.Duration) *Manifest {
	m := testManifest(id)
	m.Limits.CallTimeout = contracts.Duration(timeout)
	return m
}

func TestHandmadeOK(t *testing.T) {
	env := newTestEnv(t, EngineConfig{})
	l := env.load(t, okEnvelopeModule(`{"a":1}`), testManifest("ok.mod"), Capabilities{})
	var out map[string]int
	if err := l.Call(context.Background(), "x", map[string]any{"k": "v"}, &out, CallOptions{}); err != nil {
		t.Fatal(err)
	}
	if out["a"] != 1 {
		t.Fatalf("got %v", out)
	}
	raw, err := l.CallRaw(context.Background(), "x", nil, CallOptions{})
	if err != nil || string(raw) != `{"a":1}` {
		t.Fatalf("raw %s %v", raw, err)
	}
	if s := l.Stats(); s.Calls != 2 || s.Instantiations != 1 || s.IdleInstances != 1 {
		t.Fatalf("stats %+v", s)
	}
}

func TestInfiniteLoopTimesOut(t *testing.T) {
	for _, interp := range []bool{false, true} {
		t.Run(map[bool]string{false: "compiler", true: "interpreter"}[interp], func(t *testing.T) {
			env := newTestEnv(t, EngineConfig{Interpreter: interp, CacheDir: t.TempDir()})
			l := env.load(t, abiModule(nil, cat(opLoopForever, i64c(0)), nil), shortManifest("loop.mod", 100*time.Millisecond), Capabilities{})
			start := time.Now()
			err := l.Call(context.Background(), "spin", nil, nil, CallOptions{})
			if !errors.Is(err, ErrTimeout) {
				t.Fatalf("want ErrTimeout, got %v", err)
			}
			if d := time.Since(start); d > 5*time.Second {
				t.Fatalf("timeout took %v", d)
			}
			if s := l.Stats(); s.Failures != 1 || s.IdleInstances != 0 {
				t.Fatalf("instance must be discarded: %+v", s)
			}
			// The pool recovers: a new instance is created for the next call.
			_ = l.Call(context.Background(), "spin", nil, nil, CallOptions{})
			if s := l.Stats(); s.Instantiations != 2 {
				t.Fatalf("want re-instantiation, got %+v", s)
			}
		})
	}
}

func TestMemoryGrowBeyondLimitTraps(t *testing.T) {
	env := newTestEnv(t, EngineConfig{})
	// grow by 64 pages; trap (unreachable) when memory.grow returns -1.
	body := cat(i32c(64), opMemGrow, i32c(-1), opI32Eq,
		[]byte{0x04, tI64}, opUnreachable, []byte{0x05}, i64c(packed(256, 12)), []byte{0x0b})
	wasm := abiModule(nil, body, []wData{{256, []byte(`{"result":1}`)}})

	m := testManifest("grow.small")
	m.Limits.MemoryPages = 16
	l := env.load(t, wasm, m, Capabilities{})
	if err := l.Call(context.Background(), "g", nil, nil, CallOptions{}); !errors.Is(err, ErrTrap) {
		t.Fatalf("want trap at 16 pages, got %v", err)
	}
	m2 := testManifest("grow.big")
	m2.Limits.MemoryPages = 128
	l2 := env.load(t, wasm, m2, Capabilities{})
	if err := l2.Call(context.Background(), "g", nil, nil, CallOptions{}); err != nil {
		t.Fatalf("128 pages should allow growth: %v", err)
	}
}

func TestModuleMinMemoryAboveLimit(t *testing.T) {
	env := newTestEnv(t, EngineConfig{})
	mod := wModule{types: []wFuncType{{}}, funcs: []wFunc{{typ: 0}}, memMin: 32,
		exports: []wExport{{"memory", 2, 0}, {"csd_alloc", 0, 0}, {"csd_free", 0, 0}, {"csd_call", 0, 0}}}
	m := testManifest("min.mem")
	m.Limits.MemoryPages = 16
	if _, err := env.tryLoad(t, mod.encode(), m, Capabilities{}); err == nil {
		t.Fatal("expected load failure")
	}
}

func TestABIViolations(t *testing.T) {
	env := newTestEnv(t, EngineConfig{})
	cases := []struct {
		name string
		wasm []byte
		want error
	}{
		{"out_of_bounds", abiModule(nil, i64c(packed(70000, 10)), nil), ErrABI},
		{"not_json", abiModule(nil, i64c(packed(256, 3)), []wData{{256, []byte("xyz")}}), ErrABI},
		{"too_large", abiModule(nil, i64c(packed(0, MaxCallOutput+1)), nil), ErrABI},
		{"trap", abiModule(nil, cat(opUnreachable, i64c(0)), nil), ErrTrap},
		{"guest_error", abiModule(nil, i64c(packed(256, 32)), []wData{{256, []byte(`{"error":{"message":"x"}}       `)}}), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := env.load(t, tc.wasm, testManifest("abi."+strings.ReplaceAll(tc.name, "_", "-")), Capabilities{})
			err := l.Call(context.Background(), "f", nil, nil, CallOptions{})
			if tc.want == nil {
				var ge *GuestError
				if !errors.As(err, &ge) || ge.Code != "plugin_error" {
					t.Fatalf("want GuestError, got %v", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}

func TestCallInputChecks(t *testing.T) {
	env := newTestEnv(t, EngineConfig{})
	l := env.load(t, okEnvelopeModule("1"), testManifest("input.checks"), Capabilities{})
	ctx := context.Background()
	if _, err := l.CallRaw(ctx, "", nil, CallOptions{}); err == nil {
		t.Fatal("empty fn accepted")
	}
	if _, err := l.CallRaw(ctx, "f", make([]byte, MaxCallInput+1), CallOptions{}); err == nil {
		t.Fatal("oversize input accepted")
	}
	// input larger than the module's single page: csd_alloc's pointer is
	// invalid for it -> ABI error.
	if _, err := l.CallRaw(ctx, "f", make([]byte, 100<<10), CallOptions{}); !errors.Is(err, ErrABI) {
		t.Fatalf("want ErrABI, got %v", err)
	}
	if err := l.Call(ctx, "f", func() {}, nil, CallOptions{}); err == nil {
		t.Fatal("unencodable input accepted")
	}
	var s string
	if err := l.Call(ctx, "f", nil, &s, CallOptions{}); !errors.Is(err, ErrABI) {
		t.Fatalf("decode mismatch: %v", err)
	}
	_ = l.Close(ctx)
	if err := l.Call(ctx, "f", nil, nil, CallOptions{}); !errors.Is(err, ErrClosed) {
		t.Fatalf("want ErrClosed, got %v", err)
	}
	if err := l.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestCheckModule(t *testing.T) {
	env := newTestEnv(t, EngineConfig{})
	base := func() wModule {
		return wModule{types: []wFuncType{{params: []byte{tI32, tI32}, results: []byte{tI64}}, {}}, funcs: []wFunc{{typ: 1}}, memMin: 1,
			exports: []wExport{{"memory", 2, 0}, {"csd_alloc", 0, 0}, {"csd_free", 0, 0}, {"csd_call", 0, 0}}}
	}
	noCall := base()
	noCall.exports = noCall.exports[:3]
	noMem := base()
	noMem.noMem = true
	noMem.exports = noMem.exports[1:]
	badImp := base()
	badImp.imports = []wImport{{"env", "x", 0}}
	badImp.exports = []wExport{{"memory", 2, 0}, {"csd_alloc", 0, 1}, {"csd_free", 0, 1}, {"csd_call", 0, 1}}
	badCsd := base()
	badCsd.imports = []wImport{{"csd", "nope", 0}}
	badCsd.exports = badImp.exports
	for name, mod := range map[string]wModule{"no_call": noCall, "no_mem": noMem, "bad_import": badImp, "bad_csd": badCsd} {
		t.Run(name, func(t *testing.T) {
			if _, err := env.tryLoad(t, mod.encode(), testManifest("chk.mod"), Capabilities{}); !errors.Is(err, ErrABI) {
				t.Fatalf("want ErrABI, got %v", err)
			}
		})
	}
	if _, err := env.tryLoad(t, []byte("not wasm"), testManifest("chk.garbage"), Capabilities{}); err == nil {
		t.Fatal("garbage compiled")
	}
	// missing entry file
	if _, err := env.e.Load(context.Background(), testManifest("chk.missing"), t.TempDir(), "", Capabilities{}); err == nil {
		t.Fatal("missing entry loaded")
	}
	// fs grant without file root
	e2, _ := NewEngine(EngineConfig{}, HostServices{Logger: quietLogger()})
	defer e2.Close(context.Background())
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "plugin.wasm"), okEnvelopeModule("1"), 0o644)
	if _, err := e2.Load(context.Background(), testManifest("chk.fs"), dir, "", Capabilities{Filesystem: []FSGrant{{"x", FSReadOnly}}}); err == nil {
		t.Fatal("fs grant without root loaded")
	}
}

func TestDeniedImportFromHandmadeModule(t *testing.T) {
	env := newTestEnv(t, EngineConfig{})
	denied, other := []byte(`{"result":"denied"}`), []byte(`{"result":"other"}`)
	body := cat(i32c(0), i32c(0), opCall(0), i64c(StatusDenied), opI64Eq,
		ifI64(i64c(packed(256, len(denied))), i64c(packed(512, len(other)))))
	wasm := abiModule([]wImport{{mod: "csd", name: "serial_send"}}, body, []wData{{256, denied}, {512, other}})
	l := env.load(t, wasm, testManifest("deny.mod"), Capabilities{})
	var out string
	if err := l.Call(context.Background(), "f", nil, &out, CallOptions{}); err != nil {
		t.Fatal(err)
	}
	if out != "denied" {
		t.Fatalf("got %q", out)
	}
	if evs := env.events.ByType("plugin.capability_denied"); len(evs) != 1 || evs[0].Data["capability"] != "serial.write" {
		t.Fatalf("audit events: %+v", evs)
	}
}

func TestPoolBoundsAndConcurrency(t *testing.T) {
	env := newTestEnv(t, EngineConfig{MaxConcurrentCalls: 2})
	m := shortManifest("pool.mod", 300*time.Millisecond)
	m.Limits.MaxInstances = 2
	l := env.load(t, okEnvelopeModule("1"), m, Capabilities{})
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- l.Call(context.Background(), "f", nil, nil, CallOptions{})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if s := l.Stats(); s.Instantiations > 2 || s.Calls != 16 {
		t.Fatalf("pool exceeded: %+v", s)
	}
	// Waiting for a slot honours the caller's context.
	slow := shortManifest("pool.slow", 2*time.Second)
	ls := env.load(t, abiModule(nil, cat(opLoopForever, i64c(0)), nil), slow, Capabilities{})
	go func() { _ = ls.Call(context.Background(), "spin", nil, nil, CallOptions{}) }()
	time.Sleep(100 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := ls.Call(ctx, "spin", nil, nil, CallOptions{})
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrResourceLimit {
		t.Fatalf("want resource_limit, got %v", err)
	}
}

func TestReapIdle(t *testing.T) {
	env := newTestEnv(t, EngineConfig{IdleTTL: time.Hour})
	l := env.load(t, okEnvelopeModule("1"), testManifest("reap.mod"), Capabilities{})
	if err := l.Call(context.Background(), "f", nil, nil, CallOptions{}); err != nil {
		t.Fatal(err)
	}
	env.e.reapIdle(time.Now()) // not idle long enough
	if l.Stats().IdleInstances != 1 {
		t.Fatal("reaped too early")
	}
	env.e.reapIdle(time.Now().Add(2 * time.Hour))
	if l.Stats().IdleInstances != 0 {
		t.Fatal("not reaped")
	}
	if err := l.Call(context.Background(), "f", nil, nil, CallOptions{}); err != nil || l.Stats().Instantiations != 2 {
		t.Fatalf("after reap: %v %+v", err, l.Stats())
	}
}

func TestEngineReaperGoroutine(t *testing.T) {
	env := newTestEnv(t, EngineConfig{IdleTTL: 20 * time.Millisecond})
	l := env.load(t, okEnvelopeModule("1"), testManifest("reaper.mod"), Capabilities{})
	if err := l.Call(context.Background(), "f", nil, nil, CallOptions{}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for l.Stats().IdleInstances != 0 {
		if time.Now().After(deadline) {
			t.Fatal("reaper never ran")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNewEngineBadCacheDir(t *testing.T) {
	f := filepath.Join(t.TempDir(), "file")
	os.WriteFile(f, nil, 0o644)
	if _, err := NewEngine(EngineConfig{CacheDir: filepath.Join(f, "sub")}, HostServices{}); err == nil {
		t.Fatal("expected error")
	}
	e, err := NewEngine(EngineConfig{}, HostServices{}) // in-memory cache, default logger
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestBoundedBuffer(t *testing.T) {
	b := newBoundedBuffer(5)
	n, _ := b.Write([]byte("abc"))
	b.Write([]byte("defg"))
	if n != 3 || b.String() != "abcde" || !b.Truncated() {
		t.Fatalf("%q %v", b.String(), b.Truncated())
	}
	b.Write([]byte("z"))
	if b.String() != "abcde" {
		t.Fatal("wrote past limit")
	}
	b.Reset()
	if b.String() != "" || b.Truncated() {
		t.Fatal("reset")
	}
	if tail(b) != "" {
		t.Fatal("tail of empty")
	}
	b2 := newBoundedBuffer(2000)
	b2.Write([]byte(strings.Repeat("y", 1000)))
	if got := tail(b2); len(got) != 512+len(" (stderr: )") {
		t.Fatalf("tail len %d", len(got))
	}
}

func TestReadFileLimited(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "f")
	os.WriteFile(p, []byte("hello"), 0o644)
	if b, err := readFileLimited(p, 10); err != nil || string(b) != "hello" {
		t.Fatal(b, err)
	}
	if _, err := readFileLimited(p, 2); err == nil {
		t.Fatal("limit ignored")
	}
	if _, err := readFileLimited(d, 10); err == nil {
		t.Fatal("dir accepted")
	}
	if _, err := readFileLimited(filepath.Join(d, "nope"), 10); err == nil {
		t.Fatal("missing accepted")
	}
}

// ---- Go guest end-to-end -------------------------------------------------------

func TestHelloFingerprinterEndToEnd(t *testing.T) {
	needGuests(t)
	env := newTestEnv(t, EngineConfig{})
	mb, err := os.ReadFile("../../../plugins/examples/hello-fingerprinter/plugin.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseManifest(mb)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	l := env.load(t, helloWasm, m, m.Capabilities)
	loadTime := time.Since(start)
	fp := NewFingerprinter(m.ID, l)
	ctx := context.Background()

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start = time.Now()
	r, err := fp.Fingerprint(ctx, "", "boot...\nHello OS v2.4.1\nModel: HX-100\nSerial: FT000001\nlab-a# \n")
	first := time.Since(start)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	want := FingerprintResult{Matched: true, Confidence: 0.9, Vendor: "hello", Platform: "hello-os", Hostname: "lab-a",
		Model: "HX-100", Serial: "FT000001", Version: "2.4.1"}
	if r != want {
		t.Fatalf("got %+v", r)
	}
	inv := r.Inventory()
	if inv.Serial.Value != "FT000001" || inv.Serial.Source != "fingerprint" || inv.HARole.Value != "" {
		t.Fatalf("inventory %+v", inv)
	}
	start = time.Now()
	const N = 50
	for i := 0; i < N; i++ {
		if r, err := fp.Fingerprint(ctx, "", "nothing here"); err != nil || r.Matched {
			t.Fatal(r, err)
		}
	}
	warm := time.Since(start) / N
	inst := <-l.pool
	pages := inst.mod.Memory().Size() / 65536
	l.pool <- inst
	t.Logf("PERF hello-fingerprinter: wasm=%d KiB load(compile, cache=%s)=%v instantiate=%v first-call=%v warm-call=%v guest-memory=%d pages (%d KiB) host-heap-delta=%d KiB",
		len(helloWasm)/1024, sharedCache, loadTime, l.Stats().LastInitTime, first, warm, pages, pages*64, (int64(after.HeapAlloc)-int64(before.HeapAlloc))/1024)
}

func TestColdVsWarmCompile(t *testing.T) {
	needGuests(t)
	if testing.Short() {
		t.Skip("short")
	}
	cache := t.TempDir()
	m := testManifest("perf.compile")
	for i, label := range []string{"cold", "warm(disk cache)"} {
		env := newTestEnv(t, EngineConfig{CacheDir: cache})
		start := time.Now()
		l := env.load(t, ksWasm, m, Capabilities{})
		d := time.Since(start)
		_ = l.Close(context.Background())
		_ = env.e.Close(context.Background())
		t.Logf("PERF compile %s (%d KiB): %v", label, len(ksWasm)/1024, d)
		_ = i
	}
	// Interpreter (the linux/arm/v7 fallback): compile + instantiate + call.
	env := newTestEnv(t, EngineConfig{Interpreter: true, CacheDir: t.TempDir()})
	start := time.Now()
	l := env.load(t, helloWasm, testManifest("perf.interp"), Capabilities{})
	compile := time.Since(start)
	start = time.Now()
	var r FingerprintResult
	if err := l.Call(context.Background(), "fingerprint", map[string]string{"text": "Hello OS v1\n"}, &r, CallOptions{}); err != nil || !r.Matched {
		t.Fatal(r, err)
	}
	first := time.Since(start)
	start = time.Now()
	_ = l.Call(context.Background(), "fingerprint", map[string]string{"text": "x"}, &r, CallOptions{})
	t.Logf("PERF interpreter hello: compile=%v instantiate=%v first-call=%v warm-call=%v", compile, l.Stats().LastInitTime, first, time.Since(start))
}

func TestGuestLimits(t *testing.T) {
	needGuests(t)
	env := newTestEnv(t, EngineConfig{})
	m := shortManifest("ks.limits", 300*time.Millisecond)
	m.Limits.MemoryPages = 256 // 16 MiB
	l := env.load(t, ksWasm, m, Capabilities{})
	ctx := context.Background()

	t.Run("spin", func(t *testing.T) {
		if err := l.Call(ctx, "spin", nil, nil, CallOptions{}); !errors.Is(err, ErrTimeout) {
			t.Fatalf("want timeout, got %v", err)
		}
	})
	t.Run("alloc_ok", func(t *testing.T) {
		var n int
		if err := l.Call(ctx, "alloc", map[string]int{"MB": 2}, &n, CallOptions{}); err != nil || n != 2 {
			t.Fatal(n, err)
		}
	})
	t.Run("alloc_oom", func(t *testing.T) {
		err := l.Call(ctx, "alloc", map[string]int{"MB": 64}, nil, CallOptions{})
		if !errors.Is(err, ErrTrap) {
			t.Fatalf("want trap, got %v", err)
		}
	})
	t.Run("exit", func(t *testing.T) {
		if err := l.Call(ctx, "exit", nil, nil, CallOptions{}); !errors.Is(err, ErrTrap) || !strings.Contains(err.Error(), "exit code 3") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("panic_is_guest_error", func(t *testing.T) {
		var ge *GuestError
		if err := l.Call(ctx, "panic", nil, nil, CallOptions{}); !errors.As(err, &ge) || ge.Code != "internal" {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("errors", func(t *testing.T) {
		var ge *GuestError
		for fn, code := range map[string]string{"fail": "bad_input", "plainfail": "plugin_error", "nofunc": "not_found", "unencodable": "internal"} {
			if err := l.Call(ctx, fn, nil, nil, CallOptions{}); !errors.As(err, &ge) || ge.Code != code {
				t.Fatalf("%s: got %v", fn, err)
			}
		}
		if !strings.Contains(ge.Error(), "plugin error") {
			t.Fatal(ge.Error())
		}
	})
	t.Run("budget", func(t *testing.T) {
		m2 := testManifest("ks.budget")
		m2.Limits.HostCallBudget = 10
		lb := env.load(t, ksWasm, m2, Capabilities{})
		var out opResult
		if err := lb.Call(ctx, "op", map[string]any{"op": "budget", "n": 100}, &out, CallOptions{}); err != nil {
			t.Fatal(err)
		}
		if out.OK || out.Name != "budget_exceeded" || out.Value != nil {
			t.Fatalf("%+v", out)
		}
		if len(env.events.ByType("plugin.host_call_budget_exceeded")) != 1 {
			t.Fatal("no budget audit event")
		}
	})
	t.Run("no_env_no_args", func(t *testing.T) {
		os.Setenv("CSD_SECRET_ENV", "x")
		defer os.Unsetenv("CSD_SECRET_ENV")
		var out opResult
		if err := l.Call(ctx, "op", map[string]any{"op": "env"}, &out, CallOptions{}); err != nil {
			t.Fatal(err)
		}
		v := out.Value.(map[string]any)
		if v["env"].(float64) != 0 || v["args"].(float64) != 0 {
			t.Fatalf("leak: %v", v)
		}
	})
	t.Run("stdout_bounded", func(t *testing.T) {
		var out opResult
		if err := l.Call(ctx, "op", map[string]any{"op": "stdout", "n": 100000}, &out, CallOptions{}); err != nil || !out.OK {
			t.Fatal(out, err)
		}
	})
	t.Run("functions", func(t *testing.T) {
		var fns []string
		if err := l.Call(ctx, "functions", nil, &fns, CallOptions{}); err != nil || len(fns) < 10 {
			t.Fatal(fns, err)
		}
	})
	t.Run("echo", func(t *testing.T) {
		var s string
		if err := l.Call(ctx, "echo", json.RawMessage(`{"x":1}`), &s, CallOptions{}); err != nil || s != `{"x":1}` {
			t.Fatal(s, err)
		}
	})
}

func TestBusyPluginDoesNotStarveOthers(t *testing.T) {
	env := newTestEnv(t, EngineConfig{MaxConcurrentCalls: 4})
	busy := env.load(t, abiModule(nil, cat(opLoopForever, i64c(0)), nil), shortManifest("starve.busy", 300*time.Millisecond), Capabilities{})
	other := env.load(t, okEnvelopeModule("1"), testManifest("starve.other"), Capabilities{})
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _ = busy.Call(context.Background(), "spin", nil, nil, CallOptions{}) }()
	}
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	if err := other.Call(context.Background(), "f", nil, nil, CallOptions{}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("other plugin starved for %v", d)
	}
	wg.Wait()
}

type opResult struct {
	OK      bool   `json:"ok"`
	Code    int    `json:"code"`
	Name    string `json:"name"`
	Message string `json:"message"`
	Value   any    `json:"value"`
}
