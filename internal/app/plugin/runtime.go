package plugin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tetratelabs/wazero/sys"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Size bounds of the ABI. Every buffer crossing the sandbox is bounded.
const (
	MaxCallInput    = 4 << 20  // csd_call input JSON
	MaxCallOutput   = 4 << 20  // csd_call result JSON
	MaxHostInput    = 1 << 20  // request JSON of one csd.* import
	MaxStdCapture   = 8 << 10  // captured stdout/stderr per instance between flushes
	MaxFileBytes    = 4 << 20  // fs_read / fs_write / data_read
	MaxHTTPBody     = 1 << 20  // http_fetch request and response bodies
	MaxSerialRead   = 64 << 10 // serial_read_buffer
	MaxSerialSend   = 4 << 10  // serial_send text
	MaxSecretHandle = 16       // secret handles per call
)

var (
	// ErrTimeout is returned when a call exceeds limits.call_timeout.
	ErrTimeout = errors.New("plugin call timed out")
	// ErrTrap is returned when the guest traps or exits (including OOM).
	ErrTrap = errors.New("plugin trapped")
	// ErrABI is returned when the guest violates the ABI.
	ErrABI = errors.New("plugin ABI violation")
	// ErrClosed is returned for calls on an unloaded plugin.
	ErrClosed = errors.New("plugin closed")
)

// GuestError is an error returned by the plugin's handler.
type GuestError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *GuestError) Error() string { return "plugin error " + e.Code + ": " + e.Message }

// SerialService is the session access used by serial_read_buffer and
// serial_send. Send MUST route through the broker TX policy pipeline (TX mode,
// risk rules, approvals, redaction) using p.Source (= PLUGIN); see
// BrokerSerial for an adapter over contracts.Broker.Send.
type SerialService interface {
	ReadBuffer(ctx context.Context, sessionID string, fromSeq uint64, maxBytes int) (data []byte, nextSeq uint64, err error)
	Send(ctx context.Context, sessionID string, data []byte, p contracts.Principal) error
}

// SecretService resolves vault secrets by name.
type SecretService interface {
	Resolve(ctx context.Context, name string) ([]byte, error)
}

// EventSink receives plugin events and audit events. Publish must not block
// for long; implementations should drop/queue (bounded) instead.
type EventSink interface {
	Publish(ctx context.Context, ev contracts.Event) error
}

// HostServices are the core services exposed (capability-gated) to plugins.
// Nil services make the corresponding host functions return "unavailable".
type HostServices struct {
	Serial  SerialService
	Secrets SecretService
	Events  EventSink
	// HTTPClient is used by http_fetch; its CheckRedirect is overridden per
	// request to enforce the allowlist. Nil = a client with a 10s timeout.
	HTTPClient *http.Client
	// FileRoot is the base directory filesystem grants are relative to
	// (default <state>/files).
	FileRoot string
	Logger   *slog.Logger
}

// EngineConfig configures the shared plugin engine.
type EngineConfig struct {
	// CacheDir persists compiled modules across restarts (empty = in-memory).
	CacheDir string
	// Interpreter forces the wazero interpreter even where the compiler is
	// supported (the compiler is used on amd64/arm64 otherwise).
	Interpreter bool
	// MaxConcurrentCalls bounds concurrent plugin calls across all plugins
	// (default 4, §11).
	MaxConcurrentCalls int
	// IdleTTL closes instances idle longer than this (default 2m) to give
	// memory back on the Pi.
	IdleTTL time.Duration
	// InitTimeout bounds module instantiation incl. the guest's _initialize
	// (default 15s; Go guests under the interpreter are slow to start).
	InitTimeout time.Duration
}

// Engine owns resources shared by all loaded plugins.
type Engine struct {
	cfg   EngineConfig
	svc   HostServices
	cache wazero.CompilationCache
	sem   chan struct{}
	log   *slog.Logger

	mu      sync.Mutex
	loaded  map[*Loaded]struct{}
	stop    chan struct{}
	stopped sync.Once
	wg      sync.WaitGroup
}

// NewEngine creates an engine. Call Close to release the cache and reaper.
func NewEngine(cfg EngineConfig, svc HostServices) (*Engine, error) {
	if cfg.MaxConcurrentCalls <= 0 {
		cfg.MaxConcurrentCalls = 4
	}
	if cfg.IdleTTL <= 0 {
		cfg.IdleTTL = 2 * time.Minute
	}
	if cfg.InitTimeout <= 0 {
		cfg.InitTimeout = 15 * time.Second
	}
	e := &Engine{cfg: cfg, svc: svc, sem: make(chan struct{}, cfg.MaxConcurrentCalls),
		loaded: map[*Loaded]struct{}{}, stop: make(chan struct{}), log: svc.Logger}
	if e.log == nil {
		e.log = slog.Default()
	}
	if cfg.CacheDir != "" {
		if err := os.MkdirAll(cfg.CacheDir, 0o700); err != nil {
			return nil, fmt.Errorf("plugin cache dir: %w", err)
		}
		c, err := wazero.NewCompilationCacheWithDir(cfg.CacheDir)
		if err != nil {
			return nil, fmt.Errorf("plugin cache: %w", err)
		}
		e.cache = c
	} else {
		e.cache = wazero.NewCompilationCache()
	}
	e.wg.Add(1)
	go e.reaper()
	return e, nil
}

func (e *Engine) reaper() {
	defer e.wg.Done()
	t := time.NewTicker(e.cfg.IdleTTL / 2)
	defer t.Stop()
	for {
		select {
		case <-e.stop:
			return
		case now := <-t.C:
			e.reapIdle(now)
		}
	}
}

func (e *Engine) reapIdle(now time.Time) {
	e.mu.Lock()
	ls := make([]*Loaded, 0, len(e.loaded))
	for l := range e.loaded {
		ls = append(ls, l)
	}
	e.mu.Unlock()
	for _, l := range ls {
		l.reapIdle(now.Add(-e.cfg.IdleTTL))
	}
}

// Close unloads every plugin and stops the engine.
func (e *Engine) Close(ctx context.Context) error {
	e.stopped.Do(func() { close(e.stop) })
	e.wg.Wait()
	e.mu.Lock()
	ls := make([]*Loaded, 0, len(e.loaded))
	for l := range e.loaded {
		ls = append(ls, l)
	}
	e.mu.Unlock()
	for _, l := range ls {
		_ = l.Close(ctx)
	}
	return e.cache.Close(ctx)
}

// Loaded is a compiled plugin with its bounded instance pool.
type Loaded struct {
	e        *Engine
	Manifest *Manifest
	dir      string
	grants   Capabilities
	runtime  wazero.Runtime
	compiled wazero.CompiledModule
	initFns  []string
	pool     chan *instance // MaxInstances tokens; nil token = may instantiate
	kv       *kvStore
	roots    []*os.Root // one per filesystem grant (WASI mounts)
	log      *slog.Logger
	closed   atomic.Bool
	seq      atomic.Uint64
	idle     atomic.Int32

	// stats
	instantiations atomic.Uint64
	calls          atomic.Uint64
	failures       atomic.Uint64
	lastInitNS     atomic.Int64
}

type instance struct {
	mod      api.Module
	alloc    api.Function
	free     api.Function
	call     api.Function
	stdout   *boundedBuffer
	stderr   *boundedBuffer
	lastUsed time.Time
}

var requiredExports = []string{"csd_alloc", "csd_free", "csd_call"}

// Load compiles the plugin in dir (which contains m.Entry) with the given
// granted capabilities. stateDir holds the plugin's KV store (may be "").
func (e *Engine) Load(ctx context.Context, m *Manifest, dir, stateDir string, grants Capabilities) (*Loaded, error) {
	wasm, err := readFileLimited(filepath.Join(dir, filepath.FromSlash(m.Entry)), 64<<20)
	if err != nil {
		return nil, fmt.Errorf("read entry: %w", err)
	}
	rc := wazero.NewRuntimeConfig()
	if e.cfg.Interpreter {
		rc = wazero.NewRuntimeConfigInterpreter()
	}
	rc = rc.WithCompilationCache(e.cache).
		WithMemoryLimitPages(m.Limits.MemoryPages).
		WithCloseOnContextDone(true)
	r := wazero.NewRuntimeWithConfig(ctx, rc)
	l := &Loaded{e: e, Manifest: m, dir: dir, grants: grants, runtime: r,
		log: e.log.With("plugin", m.ID, "version", m.Version)}
	fail := func(err error) (*Loaded, error) {
		l.closeRoots()
		_ = r.Close(ctx)
		return nil, err
	}
	compiled, err := r.CompileModule(ctx, wasm)
	if err != nil {
		return fail(fmt.Errorf("compile %s: %w", m.Entry, err))
	}
	l.compiled = compiled
	if err := checkModule(compiled, m.Limits.MemoryPages); err != nil {
		return fail(err)
	}
	if _, ok := compiled.ExportedFunctions()["_initialize"]; ok {
		l.initFns = []string{"_initialize"}
	}
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, r); err != nil {
		return fail(fmt.Errorf("wasi: %w", err))
	}
	if err := l.instantiateHostModule(ctx); err != nil {
		return fail(err)
	}
	if stateDir != "" {
		l.kv, err = openKV(filepath.Join(stateDir, "kv.json"), m.Limits.KVQuotaBytes)
		if err != nil {
			return fail(err)
		}
	} else {
		l.kv, _ = openKV("", m.Limits.KVQuotaBytes)
	}
	for _, g := range grants.Filesystem {
		if e.svc.FileRoot == "" {
			return fail(errors.New("filesystem grant requires a host file root"))
		}
		dir := filepath.Join(e.svc.FileRoot, filepath.FromSlash(g.Path))
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fail(fmt.Errorf("filesystem grant %s: %w", g.Path, err))
		}
		// WASI view of the grant: an os.Root-confined, read-only fs.FS.
		// (wazero's WithDirMount does not jail "../" or symlinks; writes go
		// only through csd.fs_write, which is os.Root-confined and bounded.)
		root, err := os.OpenRoot(dir)
		if err != nil {
			return fail(fmt.Errorf("filesystem grant %s: %w", g.Path, err))
		}
		l.roots = append(l.roots, root)
	}
	l.pool = make(chan *instance, m.Limits.MaxInstances)
	for i := 0; i < m.Limits.MaxInstances; i++ {
		l.pool <- nil
	}
	e.mu.Lock()
	e.loaded[l] = struct{}{}
	e.mu.Unlock()
	return l, nil
}

// checkModule validates exports/imports against the ABI before instantiation.
func checkModule(c wazero.CompiledModule, limitPages uint32) error {
	exp := c.ExportedFunctions()
	for _, name := range requiredExports {
		if _, ok := exp[name]; !ok {
			return fmt.Errorf("%w: missing export %s", ErrABI, name)
		}
	}
	mems := c.ExportedMemories()
	mem, ok := mems["memory"]
	if !ok {
		return fmt.Errorf("%w: missing exported memory", ErrABI)
	}
	if mem.Min() > limitPages {
		return fmt.Errorf("module needs at least %d memory pages but limits.memory_pages is %d", mem.Min(), limitPages)
	}
	for _, f := range c.ImportedFunctions() {
		mod, name, _ := f.Import()
		switch mod {
		case "wasi_snapshot_preview1":
		case "csd":
			if _, ok := hostFunctionNames[name]; !ok {
				return fmt.Errorf("%w: unknown host import csd.%s", ErrABI, name)
			}
		default:
			return fmt.Errorf("%w: import from unknown module %q", ErrABI, mod)
		}
	}
	return nil
}

// newInstance instantiates one sandboxed module instance.
func (l *Loaded) newInstance(ctx context.Context) (*instance, error) {
	inst := &instance{stdout: newBoundedBuffer(MaxStdCapture), stderr: newBoundedBuffer(MaxStdCapture)}
	fsc := wazero.NewFSConfig()
	for i, g := range l.grants.Filesystem {
		fsc = fsc.WithFSMount(l.roots[i].FS(), "/"+g.Path)
	}
	mc := wazero.NewModuleConfig().
		WithName(fmt.Sprintf("%s#%d", l.Manifest.ID, l.seq.Add(1))).
		WithStartFunctions(l.initFns...).
		WithStdout(inst.stdout).WithStderr(inst.stderr).
		WithStdin(bytes.NewReader(nil)).
		WithSysWalltime().WithSysNanotime().WithSysNanosleep().
		WithRandSource(rand.Reader).
		WithFSConfig(fsc)
	// No WithArgs / WithEnv: the guest sees no arguments and no environment.
	ictx, cancel := context.WithTimeout(ctx, l.e.cfg.InitTimeout)
	defer cancel()
	ictx = withCallState(ictx, &callState{l: l, budget: l.Manifest.Limits.HostCallBudget})
	start := time.Now()
	mod, err := l.runtime.InstantiateModule(ictx, l.compiled, mc)
	l.lastInitNS.Store(int64(time.Since(start)))
	if err != nil {
		if ictx.Err() != nil {
			return nil, fmt.Errorf("instantiate: %w", ErrTimeout)
		}
		return nil, fmt.Errorf("instantiate: %w: %v%s", ErrTrap, err, tail(inst.stderr))
	}
	inst.mod = mod
	inst.alloc = mod.ExportedFunction("csd_alloc")
	inst.free = mod.ExportedFunction("csd_free")
	inst.call = mod.ExportedFunction("csd_call")
	l.instantiations.Add(1)
	return inst, nil
}

func tail(b *boundedBuffer) string {
	s := strings.TrimSpace(b.String())
	if s == "" {
		return ""
	}
	if len(s) > 512 {
		s = s[len(s)-512:]
	}
	return " (stderr: " + s + ")"
}

func (l *Loaded) acquire(ctx context.Context) (*instance, error) {
	if l.closed.Load() {
		return nil, ErrClosed
	}
	var inst *instance
	select {
	case inst = <-l.pool:
	case <-ctx.Done():
		return nil, &contracts.Error{Code: contracts.ErrResourceLimit, Message: "no plugin instance available: " + ctx.Err().Error()}
	}
	if inst != nil {
		l.idle.Add(-1)
		return inst, nil
	}
	inst, err := l.newInstance(ctx)
	if err != nil {
		l.pool <- nil
		return nil, err
	}
	return inst, nil
}

func (l *Loaded) release(ctx context.Context, inst *instance, healthy bool) {
	l.flushStd(inst)
	if !healthy || l.closed.Load() {
		_ = inst.mod.Close(ctx)
		l.pool <- nil
		return
	}
	inst.lastUsed = time.Now()
	l.idle.Add(1)
	l.pool <- inst
}

func (l *Loaded) flushStd(inst *instance) {
	for name, b := range map[string]*boundedBuffer{"stdout": inst.stdout, "stderr": inst.stderr} {
		if s := b.String(); s != "" {
			l.log.Info("plugin output", "stream", name, "text", s, "truncated", b.Truncated())
			b.Reset()
		}
	}
}

// reapIdle closes idle instances last used before cutoff.
func (l *Loaded) reapIdle(cutoff time.Time) {
	n := cap(l.pool)
	for i := 0; i < n; i++ {
		select {
		case inst := <-l.pool:
			if inst != nil && inst.lastUsed.Before(cutoff) {
				_ = inst.mod.Close(context.Background())
				l.idle.Add(-1)
				inst = nil
			}
			l.pool <- inst
		default:
			return
		}
	}
}

// CallOptions bind host context to one invocation.
type CallOptions struct {
	// Sessions the plugin may read/send to during this call. Serial host
	// functions refuse any other session id.
	Sessions []string
}

// Stats are runtime counters of a loaded plugin.
type Stats struct {
	Instantiations uint64        `json:"instantiations"`
	Calls          uint64        `json:"calls"`
	Failures       uint64        `json:"failures"`
	LastInitTime   time.Duration `json:"last_init_ns"`
	IdleInstances  int           `json:"idle_instances"`
}

// Warm instantiates one instance (running the guest's _initialize) and
// parks it in the pool, so start-up failures surface at enable time.
func (l *Loaded) Warm(ctx context.Context) error {
	inst, err := l.acquire(ctx)
	if err != nil {
		return err
	}
	l.release(ctx, inst, true)
	return nil
}

// Stats returns counters.
func (l *Loaded) Stats() Stats {
	return Stats{Instantiations: l.instantiations.Load(), Calls: l.calls.Load(), Failures: l.failures.Load(),
		LastInitTime: time.Duration(l.lastInitNS.Load()), IdleInstances: int(l.idle.Load())}
}

func (l *Loaded) checkCall(fn string, input []byte) error {
	if len(input) > MaxCallInput {
		return &contracts.Error{Code: contracts.ErrResourceLimit, Message: "plugin input too large"}
	}
	if fn == "" || len(fn) > 128 {
		return &contracts.Error{Code: contracts.ErrInvalid, Message: "invalid function name"}
	}
	return nil
}

func (l *Loaded) enterSem(ctx context.Context) error {
	select {
	case l.e.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return &contracts.Error{Code: contracts.ErrResourceLimit, Message: "plugin concurrency limit: " + ctx.Err().Error()}
	}
}

// CallRaw invokes guest function fn with a JSON input and returns the raw
// JSON result.
func (l *Loaded) CallRaw(ctx context.Context, fn string, input []byte, opts CallOptions) (json.RawMessage, error) {
	if err := l.checkCall(fn, input); err != nil {
		return nil, err
	}
	// Per-plugin instance first, global slot second: callers queued on one
	// busy plugin must not hold global slots and starve other plugins.
	inst, err := l.acquire(ctx)
	if err != nil {
		l.failures.Add(1)
		return nil, err
	}
	if err := l.enterSem(ctx); err != nil {
		l.release(context.WithoutCancel(ctx), inst, true)
		return nil, err
	}
	defer func() { <-l.e.sem }()
	out, healthy, err := l.callOn(ctx, inst, fn, input, opts)
	l.release(context.WithoutCancel(ctx), inst, healthy)
	return out, err
}

// callOn runs one call on inst; healthy=false means inst must be discarded.
func (l *Loaded) callOn(ctx context.Context, inst *instance, fn string, input []byte, opts CallOptions) (json.RawMessage, bool, error) {
	l.calls.Add(1)
	cs := &callState{l: l, budget: l.Manifest.Limits.HostCallBudget, sessions: opts.Sessions}
	cctx, cancel := context.WithTimeout(withCallState(ctx, cs), time.Duration(l.Manifest.Limits.CallTimeout))
	defer cancel()
	out, err := l.invoke(cctx, inst, fn, input)
	healthy := err == nil || errors.As(err, new(*GuestError))
	if err != nil && !healthy {
		l.failures.Add(1)
		if cctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
			err = fmt.Errorf("%w after %s", ErrTimeout, time.Duration(l.Manifest.Limits.CallTimeout))
		}
		l.log.Warn("plugin call failed", "function", fn, "err", err)
	}
	return out, healthy, err
}

// Pinned is a Caller bound to a single instance, for stateful protocols
// (console_to_pcap). Close returns the instance to the pool.
type Pinned struct {
	l       *Loaded
	inst    *instance
	healthy bool
	mu      sync.Mutex
}

// Pin reserves one instance until Close.
func (l *Loaded) Pin(ctx context.Context) (*Pinned, error) {
	inst, err := l.acquire(ctx)
	if err != nil {
		return nil, err
	}
	return &Pinned{l: l, inst: inst, healthy: true}, nil
}

// Call implements Caller on the pinned instance.
func (p *Pinned) Call(ctx context.Context, fn string, in, out any, opts CallOptions) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.inst == nil || !p.healthy {
		return ErrClosed
	}
	return decodeCall(in, out, fn, func(b []byte) (json.RawMessage, error) {
		if err := p.l.checkCall(fn, b); err != nil {
			return nil, err
		}
		if err := p.l.enterSem(ctx); err != nil {
			return nil, err
		}
		defer func() { <-p.l.e.sem }()
		raw, healthy, err := p.l.callOn(ctx, p.inst, fn, b, opts)
		p.healthy = healthy
		return raw, err
	})
}

// Close releases the instance (discarding it if a call failed).
func (p *Pinned) Close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.inst != nil {
		p.l.release(context.Background(), p.inst, p.healthy)
		p.inst = nil
	}
}

func (l *Loaded) invoke(ctx context.Context, inst *instance, fn string, input []byte) (json.RawMessage, error) {
	fnPtr, err := l.writeGuest(ctx, inst, []byte(fn))
	if err != nil {
		return nil, err
	}
	defer l.freeGuest(ctx, inst, fnPtr, uint32(len(fn)))
	inPtr, err := l.writeGuest(ctx, inst, input)
	if err != nil {
		return nil, err
	}
	defer l.freeGuest(ctx, inst, inPtr, uint32(len(input)))
	res, err := inst.call.Call(ctx, uint64(fnPtr), uint64(len(fn)), uint64(inPtr), uint64(len(input)))
	if err != nil {
		return nil, trapErr(ctx, err, inst)
	}
	if len(res) != 1 {
		return nil, fmt.Errorf("%w: csd_call returned %d values", ErrABI, len(res))
	}
	ptr, n := uint32(res[0]>>32), uint32(res[0])
	if n > MaxCallOutput {
		return nil, fmt.Errorf("%w: result of %d bytes exceeds %d", ErrABI, n, MaxCallOutput)
	}
	raw, ok := inst.mod.Memory().Read(ptr, n)
	if !ok {
		return nil, fmt.Errorf("%w: result out of bounds", ErrABI)
	}
	buf := append([]byte(nil), raw...)
	l.freeGuest(ctx, inst, ptr, n)
	var env struct {
		Result json.RawMessage `json:"result"`
		Error  *GuestError     `json:"error"`
	}
	if err := json.Unmarshal(buf, &env); err != nil {
		return nil, fmt.Errorf("%w: result is not a JSON envelope: %v", ErrABI, err)
	}
	if env.Error != nil {
		if env.Error.Code == "" {
			env.Error.Code = "plugin_error"
		}
		return nil, env.Error
	}
	return env.Result, nil
}

func trapErr(ctx context.Context, err error, inst *instance) error {
	if ctx.Err() == context.DeadlineExceeded {
		return ErrTimeout
	}
	var ee *sys.ExitError
	if errors.As(err, &ee) {
		return fmt.Errorf("%w: exit code %d%s", ErrTrap, ee.ExitCode(), tail(inst.stderr))
	}
	return fmt.Errorf("%w: %v%s", ErrTrap, err, tail(inst.stderr))
}

func (l *Loaded) writeGuest(ctx context.Context, inst *instance, b []byte) (uint32, error) {
	if len(b) == 0 {
		return 0, nil
	}
	res, err := inst.alloc.Call(ctx, uint64(len(b)))
	if err != nil {
		return 0, trapErr(ctx, err, inst)
	}
	if len(res) != 1 {
		return 0, fmt.Errorf("%w: csd_alloc returned %d values", ErrABI, len(res))
	}
	ptr := uint32(res[0])
	if ptr == 0 || !inst.mod.Memory().Write(ptr, b) {
		return 0, fmt.Errorf("%w: csd_alloc returned invalid pointer", ErrABI)
	}
	return ptr, nil
}

func (l *Loaded) freeGuest(ctx context.Context, inst *instance, ptr, n uint32) {
	if ptr == 0 || inst.mod.IsClosed() {
		return
	}
	_, _ = inst.free.Call(ctx, uint64(ptr), uint64(n))
}

// Call invokes fn with in JSON-encoded and decodes the result into out
// (if non-nil).
func (l *Loaded) Call(ctx context.Context, fn string, in, out any, opts CallOptions) error {
	return decodeCall(in, out, fn, func(b []byte) (json.RawMessage, error) { return l.CallRaw(ctx, fn, b, opts) })
}

func decodeCall(in, out any, fn string, do func([]byte) (json.RawMessage, error)) error {
	var b []byte
	if in != nil {
		var err error
		if b, err = json.Marshal(in); err != nil {
			return fmt.Errorf("encode plugin input: %w", err)
		}
	}
	raw, err := do(b)
	if err != nil {
		return err
	}
	if out == nil || len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%w: decode %s result: %v", ErrABI, fn, err)
	}
	return nil
}

// Close closes every instance and the runtime. In-flight calls fail.
func (l *Loaded) Close(ctx context.Context) error {
	if l.closed.Swap(true) {
		return nil
	}
	l.e.mu.Lock()
	delete(l.e.loaded, l)
	l.e.mu.Unlock()
	err := l.runtime.Close(ctx)
	l.closeRoots()
	return err
}

func (l *Loaded) closeRoots() {
	for _, r := range l.roots {
		_ = r.Close()
	}
	l.roots = nil
}

// ---- bounded stdout/stderr ---------------------------------------------------

type boundedBuffer struct {
	mu        sync.Mutex
	buf       []byte
	max       int
	truncated bool
}

func newBoundedBuffer(max int) *boundedBuffer { return &boundedBuffer{max: max} }

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	room := b.max - len(b.buf)
	if room < len(p) {
		b.truncated = true
		if room > 0 {
			b.buf = append(b.buf, p[:room]...)
		}
	} else {
		b.buf = append(b.buf, p...)
	}
	return len(p), nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

func (b *boundedBuffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}

func (b *boundedBuffer) Reset() {
	b.mu.Lock()
	b.buf = b.buf[:0]
	b.truncated = false
	b.mu.Unlock()
}

func readFileLimited(p string, max int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", filepath.Base(p))
	}
	if st.Size() > max {
		return nil, fmt.Errorf("%s exceeds %d bytes", filepath.Base(p), max)
	}
	b := make([]byte, st.Size())
	_, err = io.ReadFull(f, b)
	return b, err
}
