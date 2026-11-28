package script

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// RunState is the lifecycle state of a run.
type RunState string

const (
	RunQueued    RunState = "queued"
	RunRunning   RunState = "running"
	RunSucceeded RunState = "succeeded"
	RunFailed    RunState = "failed"
	RunTimeout   RunState = "timeout"
	RunCanceled  RunState = "canceled"
	RunError     RunState = "error" // could not start
)

// Run is a script execution record.
type Run struct {
	ID              string           `json:"id"`
	ScriptID        string           `json:"script_id"`
	ScriptName      string           `json:"script_name"`
	State           RunState         `json:"state"`
	Params          map[string]any   `json:"params,omitempty"` // secrets redacted
	ExitCode        *int             `json:"exit_code,omitempty"`
	Stdout          string           `json:"stdout"`
	Stderr          string           `json:"stderr"`
	StdoutTruncated bool             `json:"stdout_truncated,omitempty"`
	StderrTruncated bool             `json:"stderr_truncated,omitempty"`
	Outputs         map[string]any   `json:"outputs,omitempty"`
	OutputError     string           `json:"output_error,omitempty"`
	Error           string           `json:"error,omitempty"`
	Source          contracts.Source `json:"source,omitempty"`
	QueuedAt        time.Time        `json:"queued_at"`
	StartedAt       time.Time        `json:"started_at,omitempty"`
	FinishedAt      time.Time        `json:"finished_at,omitempty"`
	done            chan struct{}
	cancel          context.CancelFunc
}

// Done reports whether the run reached a final state.
func (r *Run) final() bool {
	switch r.State {
	case RunQueued, RunRunning:
		return false
	}
	return true
}

// Config configures a Runner.
type Config struct {
	Store       ScriptStore
	WorkRoot    string // sandbox parent dir (default <tmp>/csd-scripts)
	User        string // optional unprivileged user to run as (requires root)
	Concurrency int    // default 2 (§11)
	MaxQueued   int    // waiting runs beyond Concurrency (default 16)
	MaxOutput   int    // bytes kept per stream (default 64 KiB)
	History     int    // finished runs kept (default 100)
	ShPath      string // default /bin/sh
	PythonPath  string // default: python3 on PATH
	KeepWorkdir bool   // keep sandbox dirs (debugging)
	Logger      *slog.Logger
	Now         func() time.Time
}

// Runner executes scripts.
type Runner struct {
	cfg    Config
	log    *slog.Logger
	sem    chan struct{}
	queued atomic.Int32
	base   context.Context
	stop   context.CancelFunc

	mu    sync.Mutex
	runs  map[string]*Run
	order []string // run ids, oldest first
	wg    sync.WaitGroup
}

// NewRunner creates a runner.
func NewRunner(cfg Config) *Runner {
	if cfg.Store == nil {
		cfg.Store = NewMemStore()
	}
	if cfg.WorkRoot == "" {
		cfg.WorkRoot = filepath.Join(os.TempDir(), "csd-scripts")
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 2
	}
	if cfg.MaxQueued <= 0 {
		cfg.MaxQueued = 16
	}
	if cfg.MaxOutput <= 0 {
		cfg.MaxOutput = 64 << 10
	}
	if cfg.History <= 0 {
		cfg.History = 100
	}
	if cfg.ShPath == "" {
		cfg.ShPath = "/bin/sh"
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = contracts.Now
	}
	base, stop := context.WithCancel(context.Background())
	return &Runner{cfg: cfg, log: cfg.Logger.With("component", "script"), sem: make(chan struct{}, cfg.Concurrency),
		base: base, stop: stop, runs: map[string]*Run{}}
}

// Store returns the script library.
func (r *Runner) Store() ScriptStore { return r.cfg.Store }

// Shutdown cancels all runs and waits for them.
func (r *Runner) Shutdown() {
	r.stop()
	r.wg.Wait()
}

// Interpreter reports availability of a language runtime.
type Interpreter struct {
	Language  Language `json:"language"`
	Path      string   `json:"path,omitempty"`
	Available bool     `json:"available"`
}

func (r *Runner) interpreter(l Language) (string, error) {
	switch l {
	case LangShell:
		if st, err := os.Stat(r.cfg.ShPath); err != nil || st.IsDir() {
			return "", contracts.Errf(contracts.ErrUnavailable, "shell interpreter not available: "+r.cfg.ShPath)
		}
		return r.cfg.ShPath, nil
	case LangPython:
		p := r.cfg.PythonPath
		if p == "" {
			var err error
			if p, err = exec.LookPath("python3"); err != nil {
				return "", contracts.Errf(contracts.ErrUnavailable, "python3 is not installed")
			}
		} else if _, err := os.Stat(p); err != nil {
			return "", contracts.Errf(contracts.ErrUnavailable, "python3 is not installed: "+p)
		}
		return p, nil
	}
	return "", contracts.Errf(contracts.ErrInvalid, "unknown language")
}

// Interpreters lists language availability.
func (r *Runner) Interpreters() []Interpreter {
	var out []Interpreter
	for _, l := range []Language{LangShell, LangPython} {
		p, err := r.interpreter(l)
		out = append(out, Interpreter{Language: l, Path: p, Available: err == nil})
	}
	return out
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

// SaveScript validates and stores a script (empty ID = create).
func (r *Runner) SaveScript(ctx context.Context, s Script) (Script, error) {
	if err := s.Validate(); err != nil {
		return Script{}, contracts.Errf(contracts.ErrInvalid, err.Error())
	}
	now := r.cfg.Now()
	if s.ID == "" {
		s.ID, s.CreatedAt = newID("scr_"), now
	} else {
		old, err := r.cfg.Store.Get(ctx, s.ID)
		if err != nil {
			return Script{}, err
		}
		s.CreatedAt = old.CreatedAt
	}
	s.UpdatedAt = now
	if err := r.cfg.Store.Put(ctx, s); err != nil {
		return Script{}, err
	}
	return s, nil
}

// Start validates params and launches the script asynchronously. The run
// is bound to the runner's lifetime, not ctx.
func (r *Runner) Start(ctx context.Context, scriptID string, params map[string]any, p contracts.Principal) (Run, error) {
	run, err := r.start(ctx, scriptID, params, p)
	if err != nil {
		return Run{}, err
	}
	return r.snapshot(run), nil
}

// Execute runs a script synchronously (workflow steps, MCP). Canceling ctx
// cancels the run.
func (r *Runner) Execute(ctx context.Context, scriptID string, params map[string]any, p contracts.Principal) (Run, error) {
	run, err := r.start(ctx, scriptID, params, p)
	if err != nil {
		return Run{}, err
	}
	select {
	case <-run.done:
	case <-ctx.Done():
		run.cancel()
		<-run.done
	}
	return r.snapshot(run), nil
}

func (r *Runner) start(ctx context.Context, scriptID string, params map[string]any, p contracts.Principal) (*Run, error) {
	s, err := r.cfg.Store.Get(ctx, scriptID)
	if err != nil {
		return nil, err
	}
	typed, err := s.ResolveParams(params)
	if err != nil {
		return nil, contracts.Errf(contracts.ErrInvalid, err.Error())
	}
	interp, err := r.interpreter(s.Language)
	if err != nil {
		return nil, err
	}
	if r.base.Err() != nil {
		return nil, contracts.Errf(contracts.ErrUnavailable, "script runner is shutting down")
	}
	if int(r.queued.Add(1)) > r.cfg.Concurrency+r.cfg.MaxQueued {
		r.queued.Add(-1)
		return nil, contracts.Errf(contracts.ErrResourceLimit, "too many script runs queued")
	}
	rctx, cancel := context.WithCancel(r.base)
	run := &Run{ID: newID("run_"), ScriptID: s.ID, ScriptName: s.Name, State: RunQueued, Params: redact(s, typed),
		Source: p.Source, QueuedAt: r.cfg.Now(), done: make(chan struct{}), cancel: cancel}
	r.mu.Lock()
	r.runs[run.ID] = run
	r.order = append(r.order, run.ID)
	r.trimLocked()
	r.mu.Unlock()
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer r.queued.Add(-1)
		defer cancel()
		defer close(run.done)
		select {
		case r.sem <- struct{}{}:
		case <-rctx.Done():
			r.finish(run, func(x *Run) { x.State, x.Error = RunCanceled, "canceled while queued" })
			return
		}
		defer func() { <-r.sem }()
		r.execute(rctx, run, s, interp, typed)
	}()
	return run, nil
}

func redact(s Script, typed map[string]any) map[string]any {
	out := map[string]any{}
	for _, p := range s.Params {
		if v, ok := typed[p.Name]; ok {
			if p.Type == PSecret {
				v = "***"
			}
			out[p.Name] = v
		}
	}
	return out
}

// trimLocked drops the oldest finished runs beyond History.
func (r *Runner) trimLocked() {
	for len(r.order) > r.cfg.History {
		dropped := false
		for i, id := range r.order {
			if run := r.runs[id]; run == nil || run.final() {
				delete(r.runs, id)
				r.order = append(r.order[:i], r.order[i+1:]...)
				dropped = true
				break
			}
		}
		if !dropped {
			return
		}
	}
}

func (r *Runner) finish(run *Run, f func(*Run)) {
	r.mu.Lock()
	f(run)
	run.FinishedAt = r.cfg.Now()
	r.mu.Unlock()
}

func (r *Runner) snapshot(run *Run) Run {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := *run
	c.done, c.cancel = nil, nil
	return c
}

// Get returns a run by ID.
func (r *Runner) Get(id string) (Run, error) {
	r.mu.Lock()
	run, ok := r.runs[id]
	r.mu.Unlock()
	if !ok {
		return Run{}, contracts.Errf(contracts.ErrNotFound, "run not found")
	}
	return r.snapshot(run), nil
}

// Wait blocks until the run finishes or ctx ends.
func (r *Runner) Wait(ctx context.Context, id string) (Run, error) {
	r.mu.Lock()
	run, ok := r.runs[id]
	r.mu.Unlock()
	if !ok {
		return Run{}, contracts.Errf(contracts.ErrNotFound, "run not found")
	}
	select {
	case <-run.done:
	case <-ctx.Done():
	}
	return r.snapshot(run), nil
}

// Cancel stops a queued or running run.
func (r *Runner) Cancel(id string) error {
	r.mu.Lock()
	run, ok := r.runs[id]
	r.mu.Unlock()
	if !ok {
		return contracts.Errf(contracts.ErrNotFound, "run not found")
	}
	run.cancel()
	return nil
}

// Runs lists recent runs, newest first, optionally for one script.
func (r *Runner) Runs(scriptID string) []Run {
	r.mu.Lock()
	ids := append([]string(nil), r.order...)
	r.mu.Unlock()
	out := []Run{}
	for i := len(ids) - 1; i >= 0; i-- {
		r.mu.Lock()
		run, ok := r.runs[ids[i]]
		r.mu.Unlock()
		if ok && (scriptID == "" || run.ScriptID == scriptID) {
			out = append(out, r.snapshot(run))
		}
	}
	return out
}

// cappedBuffer keeps the first max bytes and counts the rest.
type cappedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
			c.truncated = true
		} else {
			c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil // never block or fail the child
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func (r *Runner) execute(ctx context.Context, run *Run, s Script, interp string, typed map[string]any) {
	r.mu.Lock()
	run.State, run.StartedAt = RunRunning, r.cfg.Now()
	r.mu.Unlock()

	fail := func(err error) {
		r.finish(run, func(x *Run) { x.State, x.Error = RunError, err.Error() })
	}
	cred, err := r.credential()
	if err != nil {
		fail(err)
		return
	}
	if err := os.MkdirAll(r.cfg.WorkRoot, 0o711); err != nil {
		fail(fmt.Errorf("work root: %w", err))
		return
	}
	dir, err := os.MkdirTemp(r.cfg.WorkRoot, run.ID+"-")
	if err != nil {
		fail(fmt.Errorf("sandbox: %w", err))
		return
	}
	if !r.cfg.KeepWorkdir {
		defer os.RemoveAll(dir)
	}
	ext := ".sh"
	if s.Language == LangPython {
		ext = ".py"
	}
	file := filepath.Join(dir, "script"+ext)
	outFile := filepath.Join(dir, "output.json")
	if err := os.WriteFile(file, []byte(s.Body), 0o500); err != nil {
		fail(err)
		return
	}
	if cred != nil {
		if err := chownTree(dir, cred); err != nil {
			fail(fmt.Errorf("sandbox ownership: %w", err))
			return
		}
	}

	env := []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + dir, "TMPDIR=" + dir, "LANG=C.UTF-8", "LC_ALL=C.UTF-8",
		"CSD_WORKDIR=" + dir, "CSD_OUTPUT=" + outFile, "CSD_RUN_ID=" + run.ID, "CSD_SCRIPT_ID=" + s.ID,
	}
	if s.Language == LangPython {
		env = append(env, "PYTHONDONTWRITEBYTECODE=1", "PYTHONUNBUFFERED=1")
	}
	names := make([]string, 0, len(typed))
	for k := range typed {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		env = append(env, "CSD_PARAM_"+EnvName(k)+"="+fmt.Sprint(typed[k]))
	}
	stdin, _ := json.Marshal(map[string]any{"run_id": run.ID, "script_id": s.ID, "params": typed})

	tctx, cancel := context.WithTimeout(ctx, time.Duration(s.Timeout))
	defer cancel()
	args := []string{file}
	if s.Language == LangPython {
		args = []string{"-I", file} // isolated mode: no user site, no cwd on sys.path
	}
	cmd := exec.CommandContext(tctx, interp, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin = bytes.NewReader(stdin)
	stdout := &cappedBuffer{max: r.cfg.MaxOutput}
	stderr := &cappedBuffer{max: r.cfg.MaxOutput}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	setProcAttrs(cmd, cred)
	cmd.Cancel = func() error { return killGroup(cmd) }
	cmd.WaitDelay = 2 * time.Second

	runErr := cmd.Run()
	// Reap any remaining group members (background children) regardless.
	_ = killGroup(cmd)

	r.finish(run, func(x *Run) {
		x.Stdout, x.Stderr = stdout.String(), stderr.String()
		x.StdoutTruncated, x.StderrTruncated = stdout.truncated, stderr.truncated
		if cmd.ProcessState != nil {
			code := cmd.ProcessState.ExitCode()
			x.ExitCode = &code
		}
		switch {
		case errors.Is(tctx.Err(), context.DeadlineExceeded) && ctx.Err() == nil:
			x.State, x.Error = RunTimeout, "timeout after "+time.Duration(s.Timeout).String()
		case ctx.Err() != nil:
			x.State, x.Error = RunCanceled, "canceled"
		case runErr == nil:
			x.State = RunSucceeded
		default:
			x.State = RunFailed
			var ee *exec.ExitError
			if !errors.As(runErr, &ee) {
				x.Error = runErr.Error()
			}
		}
		x.Outputs, x.OutputError = parseOutputs(outFile, x.Stdout)
	})
}

// parseOutputs reads $CSD_OUTPUT (JSON object) or else the last non-empty
// stdout line if it is a JSON object.
func parseOutputs(outFile, stdout string) (map[string]any, string) {
	if f, err := os.Open(outFile); err == nil {
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
		if err != nil {
			return nil, "read $CSD_OUTPUT: " + err.Error()
		}
		if len(b) > 1<<20 {
			return nil, "$CSD_OUTPUT larger than 1 MiB"
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, "$CSD_OUTPUT is not a JSON object"
		}
		return m, ""
	}
	lines := strings.Split(strings.TrimRight(stdout, "\r\n \t"), "\n")
	last := strings.TrimSpace(lines[len(lines)-1])
	if strings.HasPrefix(last, "{") {
		var m map[string]any
		if json.Unmarshal([]byte(last), &m) == nil {
			return m, ""
		}
	}
	return nil, ""
}

// runAs describes the target credentials.
type runAs struct {
	uid, gid uint32
}

func (r *Runner) credential() (*runAs, error) {
	if r.cfg.User == "" {
		return nil, nil
	}
	u, err := user.Lookup(r.cfg.User)
	if err != nil {
		return nil, contracts.Errf(contracts.ErrUnavailable, "script user "+r.cfg.User+" not found")
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	if uid == 0 {
		return nil, contracts.Errf(contracts.ErrInvalid, "refusing to run scripts as root")
	}
	if uint32(os.Geteuid()) == uint32(uid) {
		return nil, nil // already that user
	}
	if os.Geteuid() != 0 {
		return nil, contracts.Errf(contracts.ErrUnavailable, "cannot switch to script user "+r.cfg.User+" (not running as root)")
	}
	return &runAs{uid: uint32(uid), gid: uint32(gid)}, nil
}

func chownTree(dir string, c *runAs) error {
	return filepath.Walk(dir, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, int(c.uid), int(c.gid))
	})
}
