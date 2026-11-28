// Package workflow is the DAG workflow engine (§37).
//
// # Execution semantics
//
// A run executes the steps of a snapshotted Definition. A step becomes
// eligible when all its depends_on are terminal; then:
//
//   - Dependency outcome classes: OK = succeeded, or failed with
//     on_failure=continue; SKIPPED = skipped; BAD = anything else (failed and
//     handled by goto, cancelled, interrupted without continue).
//   - Normal step: runs when every dependency is OK; if any dependency is
//     SKIPPED or BAD, the step is skipped (skips propagate downstream).
//   - join (params.mode): "all" waits for every dependency, tolerates SKIPPED
//     ones and runs if at least one is OK and none is BAD; "any" runs as soon
//     as one dependency is OK; "n_of_m" runs as soon as params.n are OK.
//     Joins count only dependencies that actually succeeded (a failure
//     absorbed by on_failure=continue does not count). When a join can no longer be satisfied it is skipped if all its
//     dependencies were skipped, otherwise it fails (and follows on_failure).
//   - condition: evaluated once dependencies are satisfied; falsy => skipped.
//   - condition/branch nodes skip the steps listed in non-selected branches.
//   - parallel is a no-op fan-out marker; the DAG itself provides parallelism,
//     bounded per run by Definition.Concurrency (default 4) and globally by
//     Config.MaxConcurrentRuns (default 4).
//
// Failures: a failed attempt is retried (retry.max extra attempts with
// backoff) unless the error is permanent (risk_blocked, invalid_argument,
// forbidden, denied/expired approvals, validation errors, unavailable
// dependencies). After the final attempt, on_failure decides: "fail" (default)
// stops launching new steps, waits for running ones and fails the run;
// "continue" treats the failure as OK for dependents; "goto" activates the
// handler step (a step that is the target of a goto; handlers have no
// depends_on, run only when activated, and are skipped otherwise). Each
// handler runs at most once and a run allows at most 64 gotos, so goto
// cannot loop. A run with handled failures still succeeds unless a handler
// (or another step) fails unhandled; use a "fail" node in the handler chain
// to fail the run explicitly after cleanup.
//
// Persistence and resume: run state is saved to the RunStore after every
// transition. On Resume, runs that were queued or running are re-queued;
// steps found "running" are re-executed when idempotent, otherwise marked
// "interrupted" and routed through their on_failure path (no retry).
// Approval nodes are idempotent: the approval id is persisted before waiting,
// so a resumed run waits on the same approval.
//
// TX: all terminal input goes through contracts.Broker.Send with
// Source=WORKFLOW. approval_required is waited on via ApprovalGate
// (the broker is assumed to have queued the TX and to send it once
// approved; it is not re-sent). risk_blocked fails the step permanently.
package workflow

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/expr"
	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/workflow/clock"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Config wires the engine's dependencies.
type Config struct {
	Broker      contracts.Broker
	Store       RunStore // default NewMemoryStore()
	Events      EventSink
	Secrets     SecretResolver
	Devices     DeviceResolver
	Macros      macro.Library
	Scripts     ScriptRunner
	Tools       ToolRunner
	Transfers   TransferRunner
	Configs     ConfigManager
	Notifier    Notifier
	Approvals   ApprovalGate
	Definitions DefinitionStore
	Risk        RiskEvaluator
	Clock       clock.Clock
	Logger      *slog.Logger

	MaxConcurrentRuns int           // global limit, default 4
	MaxQueuedRuns     int           // pending queue bound, default 64
	ApprovalTimeout   time.Duration // default for approval nodes and TX approvals, default 1h
}

// Engine executes workflow runs.
type Engine struct {
	cfg        Config
	clk        clock.Clock
	log        *slog.Logger
	base       context.Context
	baseCancel context.CancelFunc
	queue      chan *Run
	mu         sync.Mutex
	active     map[string]*runCtl
	wg         sync.WaitGroup
	closed     bool
}

type runCtl struct {
	cancel context.CancelCauseFunc
	done   chan struct{}
	ctx    context.Context
}

var (
	errUserCancel = errors.New("run cancelled")
	errRunTimeout = errors.New("run timed out")
	// ErrClosed is returned after Close.
	ErrClosed = errors.New("workflow engine closed")
)

// New creates an engine and starts its worker pool.
func New(cfg Config) *Engine {
	if cfg.Store == nil {
		cfg.Store = NewMemoryStore()
	}
	if cfg.MaxConcurrentRuns <= 0 {
		cfg.MaxConcurrentRuns = 4
	}
	if cfg.MaxQueuedRuns <= 0 {
		cfg.MaxQueuedRuns = 64
	}
	if cfg.ApprovalTimeout <= 0 {
		cfg.ApprovalTimeout = time.Hour
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	e := &Engine{cfg: cfg, clk: clock.Or(cfg.Clock), log: log.With("component", "workflow"),
		queue: make(chan *Run, cfg.MaxQueuedRuns), active: map[string]*runCtl{}}
	e.base, e.baseCancel = context.WithCancel(context.Background())
	for i := 0; i < cfg.MaxConcurrentRuns; i++ {
		e.wg.Add(1)
		go e.worker()
	}
	return e
}

// Close stops all runs without marking them finished (they stay resumable)
// and waits for workers to exit.
func (e *Engine) Close() {
	e.mu.Lock()
	e.closed = true
	e.mu.Unlock()
	e.baseCancel()
	e.wg.Wait()
}

func (e *Engine) worker() {
	defer e.wg.Done()
	for {
		select {
		case <-e.base.Done():
			return
		case r := <-e.queue:
			e.execute(r, 0)
		}
	}
}

func newID() string {
	var b [10]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Start validates the definition and inputs, persists a queued run and
// schedules it. It returns ErrResourceLimit (as *contracts.Error) when the
// queue is full.
func (e *Engine) Start(ctx context.Context, def *Definition, inputs map[string]any, trig Trigger) (*Run, error) {
	r, err := e.newRun(def, inputs, trig)
	if err != nil {
		return nil, err
	}
	ctl := e.register(r.ID)
	if ctl == nil {
		return nil, ErrClosed
	}
	if err := e.save(r); err != nil {
		e.unregister(r.ID)
		return nil, err
	}
	select {
	case e.queue <- r.Clone():
	default:
		r.Status, r.Error, r.FinishedAt = RunFailed, "run queue full", e.clk.Now()
		_ = e.save(r)
		e.unregister(r.ID)
		return nil, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("workflow queue full (%d runs)", e.cfg.MaxQueuedRuns))
	}
	e.emit("workflow.run.queued", "info", r, "", "run queued", nil)
	return r, nil
}

func (e *Engine) newRun(def *Definition, inputs map[string]any, trig Trigger) (*Run, error) {
	if def == nil {
		return nil, contracts.Errf(contracts.ErrInvalid, "nil definition")
	}
	if err := def.Validate(); err != nil {
		return nil, err
	}
	in, err := def.CoerceInputs(inputs)
	if err != nil {
		return nil, err
	}
	snap := (&Run{Definition: def}).Clone().Definition
	snap.normalize()
	if trig.Type == "" {
		trig.Type = "manual"
	}
	if trig.Principal.Name == "" {
		trig.Principal.Name = "anonymous"
	}
	r := &Run{
		ID: newID(), WorkflowID: def.ID, WorkflowName: def.Name, Definition: snap,
		Inputs: in, Vars: map[string]any{}, Status: RunQueued, Trigger: trig,
		Steps: map[string]*StepState{}, CreatedAt: e.clk.Now(),
	}
	for k, v := range snap.Vars {
		r.Vars[k] = v
	}
	for _, s := range snap.Steps {
		r.Steps[s.ID] = &StepState{Status: StepPending}
	}
	return r, nil
}

func (e *Engine) register(id string) *runCtl {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	ctx, cancel := context.WithCancelCause(e.base)
	ctl := &runCtl{cancel: cancel, done: make(chan struct{}), ctx: ctx}
	e.active[id] = ctl
	return ctl
}

func (e *Engine) unregister(id string) {
	e.mu.Lock()
	ctl := e.active[id]
	delete(e.active, id)
	e.mu.Unlock()
	if ctl != nil {
		ctl.cancel(nil)
		close(ctl.done)
	}
}

func (e *Engine) ctl(id string) *runCtl {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.active[id]
}

func (e *Engine) save(r *Run) error {
	if err := e.cfg.Store.SaveRun(context.Background(), r); err != nil {
		e.log.Error("persist run", "run_id", r.ID, "err", err)
		return err
	}
	return nil
}

// Get returns the latest persisted state of a run.
func (e *Engine) Get(ctx context.Context, id string) (*Run, error) {
	return e.cfg.Store.GetRun(ctx, id)
}

// List returns runs from the store.
func (e *Engine) List(ctx context.Context, f RunFilter) ([]*Run, error) {
	return e.cfg.Store.ListRuns(ctx, f)
}

// Wait blocks until the run is no longer active (finished, or stopped by
// Close) and returns its persisted state.
func (e *Engine) Wait(ctx context.Context, id string) (*Run, error) {
	if c := e.ctl(id); c != nil {
		select {
		case <-c.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return e.Get(ctx, id)
}

// Cancel requests cancellation of a queued or running run.
func (e *Engine) Cancel(ctx context.Context, id string) error {
	c := e.ctl(id)
	if c == nil {
		r, err := e.Get(ctx, id)
		if err != nil {
			return err
		}
		if r.Status.Terminal() {
			return contracts.Errf(contracts.ErrConflict, "run already finished")
		}
		return contracts.Errf(contracts.ErrUnavailable, "run is not active on this engine")
	}
	c.cancel(errUserCancel)
	return nil
}

// Resume re-queues runs that were queued or running when the process
// stopped. It returns the number of runs resumed.
func (e *Engine) Resume(ctx context.Context) (int, error) {
	runs, err := e.cfg.Store.ListRuns(ctx, RunFilter{Unfinished: true, Limit: DefaultMaxRuns})
	if err != nil {
		return 0, err
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].CreatedAt.Before(runs[j].CreatedAt) })
	n := 0
	for _, r := range runs {
		if e.ctl(r.ID) != nil {
			continue
		}
		if r.Trigger.ParentRunID != "" {
			// Child runs are owned by their parent's sub_workflow step, which is
			// itself interrupted on resume.
			r.Status, r.Error, r.FinishedAt = RunFailed, "interrupted by restart", e.clk.Now()
			_ = e.save(r)
			continue
		}
		if e.register(r.ID) == nil {
			return n, ErrClosed
		}
		r.Resumed++
		_ = e.save(r)
		select {
		case e.queue <- r:
			n++
			e.emit("workflow.run.resumed", "notice", r, "", "run resumed after restart", nil)
		default:
			e.unregister(r.ID)
			return n, contracts.Errf(contracts.ErrResourceLimit, "workflow queue full during resume")
		}
	}
	return n, nil
}

func (e *Engine) emit(typ, sev string, r *Run, stepID, msg string, data map[string]any) {
	if e.cfg.Events == nil {
		return
	}
	d := map[string]any{"run_id": r.ID, "workflow_id": r.WorkflowID}
	if stepID != "" {
		d["step_id"] = stepID
	}
	for k, v := range data {
		d[k] = v
	}
	e.cfg.Events.Emit(contracts.Event{
		ID: newID(), TS: e.clk.Now(), Severity: sev, Category: "workflow", Type: typ,
		Message: msg, Source: contracts.SourceWorkflow, Data: d,
	})
}

// execute runs r to completion (or until aborted) on the calling goroutine.
func (e *Engine) execute(r *Run, depth int) *Run {
	ctl := e.ctl(r.ID)
	if ctl == nil {
		return r
	}
	defer e.unregister(r.ID)
	if ctl.ctx.Err() != nil && errors.Is(context.Cause(ctl.ctx), errUserCancel) && r.Status == RunQueued {
		r.Status, r.Error, r.FinishedAt = RunCancelled, "cancelled before start", e.clk.Now()
		for _, st := range r.Steps {
			st.Status, st.Reason = StepSkipped, "run cancelled"
		}
		_ = e.save(r)
		e.emit("workflow.run.cancelled", "notice", r, "", "run cancelled", nil)
		return r
	}
	if ctl.ctx.Err() != nil {
		return r // engine closing
	}
	def := r.Definition
	order, _ := def.topoOrder()
	par := def.Concurrency
	if par <= 0 {
		par = DefaultParallel
	}
	c := &coord{
		e: e, run: r, def: def, order: order, parallel: par, depth: depth,
		ctx: ctl.ctx, cancel: ctl.cancel,
		results:     make(chan stepResult, par),
		checkpoints: make(chan checkpoint, par),
		running:     map[string]bool{},
		handlers:    map[string]bool{},
	}
	for _, s := range def.Steps {
		if s.OnFailure == OnFailureGoto {
			c.handlers[s.Goto] = true
		}
	}
	if def.Timeout > 0 {
		t := e.clk.AfterFunc(time.Duration(def.Timeout), func() { ctl.cancel(errRunTimeout) })
		defer t.Stop()
	}
	if r.Status == RunQueued || r.StartedAt.IsZero() {
		r.StartedAt = e.clk.Now()
	}
	r.Status = RunRunning
	c.recoverInterrupted()
	_ = e.save(r)
	e.emit("workflow.run.started", "info", r, "", "run started", nil)
	c.loop()
	return r
}

type stepResult struct {
	id        string
	outputs   map[string]any
	errMsg    string
	errCode   string
	failed    bool
	permanent bool
	aborted   bool
}

type checkpoint struct {
	id  string
	fn  func(*StepState)
	ack chan struct{}
}

type coord struct {
	e           *Engine
	run         *Run
	def         *Definition
	order       []string
	parallel    int
	depth       int
	ctx         context.Context
	cancel      context.CancelCauseFunc
	results     chan stepResult
	checkpoints chan checkpoint
	running     map[string]bool
	handlers    map[string]bool
	failing     bool
}

func (c *coord) save() { _ = c.e.save(c.run) }

func (c *coord) now() time.Time { return c.e.clk.Now() }

// recoverInterrupted handles steps left "running" by a previous process.
func (c *coord) recoverInterrupted() {
	for _, id := range c.order {
		st := c.run.Steps[id]
		if st.Status != StepRunning {
			continue
		}
		s := c.def.StepByID(id)
		if c.idempotent(s) {
			st.Status = StepPending
			if st.Attempt > 0 {
				st.Attempt--
			}
			continue
		}
		st.Status = StepInterrupted
		st.FinishedAt = c.now()
		c.e.emit("workflow.step.interrupted", "warning", c.run, id, "step interrupted by restart", nil)
		c.failStep(id, "interrupted by restart (step is not idempotent)", "interrupted", true)
	}
}

func (c *coord) idempotent(s *Step) bool {
	if s.Idempotent != nil {
		return *s.Idempotent
	}
	if spec, ok := catalogByType[s.Type]; ok {
		return spec.Idempotent
	}
	return false
}

func (c *coord) loop() {
	for {
		if c.ctx.Err() != nil {
			c.abort()
			return
		}
		c.schedule()
		if len(c.running) == 0 && !c.hasRetryWait() {
			if c.skipDormant() {
				continue
			}
			c.finish()
			return
		}
		var timer clock.Timer
		var timerC <-chan time.Time
		if at := c.nextRetry(); !at.IsZero() && !c.failing {
			timer = c.e.clk.NewTimer(at.Sub(c.now()))
			timerC = timer.C()
		}
		select {
		case r := <-c.results:
			c.apply(r)
		case cp := <-c.checkpoints:
			c.applyCheckpoint(cp)
		case <-timerC:
		case <-c.ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			c.abort()
			return
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (c *coord) applyCheckpoint(cp checkpoint) {
	if st := c.run.Steps[cp.id]; st != nil {
		cp.fn(st)
		c.save()
	}
	close(cp.ack)
}

func (c *coord) hasRetryWait() bool {
	if c.failing {
		return false
	}
	for _, st := range c.run.Steps {
		if st.Status == StepRetryWait {
			return true
		}
	}
	return false
}

func (c *coord) nextRetry() time.Time {
	var at time.Time
	for _, st := range c.run.Steps {
		if st.Status == StepRetryWait && (at.IsZero() || st.NextAttemptAt.Before(at)) {
			at = st.NextAttemptAt
		}
	}
	return at
}

type depClass int

const (
	depOK depClass = iota
	depSkipped
	depBad
	depPending
)

func (c *coord) classify(id string) depClass {
	st := c.run.Steps[id]
	switch {
	case !st.Status.Terminal():
		return depPending
	case st.Status == StepSucceeded:
		return depOK
	case st.Status == StepSkipped:
		return depSkipped
	case st.Handled && c.def.StepByID(id).OnFailure == OnFailureContinue:
		return depOK
	}
	return depBad
}

type readiness int

const (
	rWait readiness = iota
	rRun
	rSkip
	rFail
)

func (c *coord) readiness(s *Step) (readiness, string) {
	st := c.run.Steps[s.ID]
	if c.handlers[s.ID] {
		if st.Activated {
			return rRun, ""
		}
		return rWait, ""
	}
	var ok, skipped, bad, pending int
	var firstBad, firstSkip string
	isJoin := s.Type == "join"
	for _, d := range s.DependsOn {
		cl := c.classify(d)
		if isJoin && cl == depOK && c.run.Steps[d].Status != StepSucceeded {
			cl = depBad // joins count real successes only
		}
		switch cl {
		case depOK:
			ok++
		case depSkipped:
			skipped++
			if firstSkip == "" {
				firstSkip = d
			}
		case depBad:
			bad++
			if firstBad == "" {
				firstBad = d
			}
		default:
			pending++
		}
	}
	total := len(s.DependsOn)
	if isJoin {
		mode, n := joinParams(s)
		switch mode {
		case "any":
			n = 1
		case "all":
			if pending > 0 {
				return rWait, ""
			}
			if bad > 0 {
				return rFail, fmt.Sprintf("join(all): dependency %q did not succeed", firstBad)
			}
			if ok == 0 {
				return rSkip, "join: all dependencies skipped"
			}
			return rRun, ""
		}
		if ok >= n {
			return rRun, ""
		}
		if ok+pending >= n {
			return rWait, ""
		}
		if skipped == total {
			return rSkip, "join: all dependencies skipped"
		}
		return rFail, fmt.Sprintf("join(%s): %d of %d dependencies succeeded, need %d", mode, ok, total, n)
	}
	if pending > 0 {
		return rWait, ""
	}
	if bad > 0 {
		return rSkip, fmt.Sprintf("dependency %q did not succeed", firstBad)
	}
	if skipped > 0 {
		return rSkip, fmt.Sprintf("dependency %q was skipped", firstSkip)
	}
	return rRun, ""
}

func joinParams(s *Step) (string, int) {
	mode, _ := s.Params["mode"].(string)
	if mode == "" {
		mode = "all"
	}
	n := 0
	switch x := s.Params["n"].(type) {
	case int64:
		n = int(x)
	case int:
		n = x
	case float64:
		n = int(x)
	}
	return mode, n
}

func (c *coord) schedule() {
	for changed := true; changed; {
		changed = false
		for _, id := range c.order {
			st := c.run.Steps[id]
			s := c.def.StepByID(id)
			retryDue := st.Status == StepRetryWait && !c.now().Before(st.NextAttemptAt)
			if st.Status != StepPending && !retryDue {
				continue
			}
			if c.failing {
				continue
			}
			if retryDue {
				if len(c.running) < c.parallel {
					c.launch(s)
					changed = true
				}
				continue
			}
			rd, reason := c.readiness(s)
			switch rd {
			case rSkip:
				c.skip(id, reason)
				changed = true
			case rFail:
				st.Attempt = 1
				st.StartedAt = c.now()
				c.failStep(id, reason, "join_unsatisfied", true)
				changed = true
			case rRun:
				if len(c.running) >= c.parallel {
					continue
				}
				if s.Condition != "" {
					ok, err := expr.EvalBool(s.Condition, c.env())
					if err != nil {
						st.Attempt = 1
						c.failStep(id, "condition: "+err.Error(), "invalid_argument", true)
						changed = true
						continue
					}
					if !ok {
						c.skip(id, "condition is false")
						changed = true
						continue
					}
				}
				c.launch(s)
				changed = true
			}
		}
	}
}

func (c *coord) skip(id, reason string) {
	st := c.run.Steps[id]
	st.Status, st.Reason, st.FinishedAt = StepSkipped, reason, c.now()
	c.save()
	c.e.emit("workflow.step.skipped", "info", c.run, id, "step skipped: "+reason, nil)
}

func (c *coord) skipDormant() bool {
	changed := false
	for _, id := range c.order {
		st := c.run.Steps[id]
		if st.Status == StepPending && c.handlers[id] && !st.Activated {
			c.skip(id, "failure handler not triggered")
			changed = true
		}
	}
	return changed
}

// env builds the expression environment. Secret inputs appear as opaque
// tokens that are resolved only inside step execution.
func (c *coord) env() expr.Env {
	return buildEnv(c.run)
}

func buildEnv(r *Run) expr.Env {
	steps := map[string]any{}
	for id, st := range r.Steps {
		outs := st.Outputs
		if outs == nil {
			outs = map[string]any{}
		}
		steps[id] = map[string]any{"status": string(st.Status), "outputs": outs, "error": st.Error, "attempt": st.Attempt}
	}
	inputs := map[string]any{}
	secretInputs := map[string]bool{}
	if r.Definition != nil {
		for _, in := range r.Definition.Inputs {
			if in.Type == InputSecret {
				secretInputs[in.Name] = true
			}
		}
	}
	for k, v := range r.Inputs {
		if secretInputs[k] {
			inputs[k] = secretToken(expr.String(v))
		} else {
			inputs[k] = v
		}
	}
	vars := r.Vars
	if vars == nil {
		vars = map[string]any{}
	}
	return expr.Env{
		"inputs":   inputs,
		"vars":     vars,
		"steps":    steps,
		"run":      map[string]any{"id": r.ID, "workflow_id": r.WorkflowID, "trigger": r.Trigger.Type},
		"workflow": map[string]any{"id": r.WorkflowID, "name": r.WorkflowName},
	}
}

func (c *coord) launch(s *Step) {
	st := c.run.Steps[s.ID]
	st.Status, st.StartedAt, st.NextAttemptAt, st.Error, st.ErrorCode = StepRunning, c.now(), time.Time{}, "", ""
	st.Attempt++
	attempt := st.Attempt
	env := c.env()
	pm, err := renderParams(s, env)
	if err != nil {
		c.failStep(s.ID, "params: "+err.Error(), "invalid_argument", true)
		return
	}
	c.running[s.ID] = true
	c.save()
	c.e.emit("workflow.step.started", "info", c.run, s.ID, "step started", map[string]any{"attempt": attempt, "type": s.Type})
	spec := catalogByType[s.Type]
	x := &Exec{
		Engine: c.e, RunID: c.run.ID, WorkflowID: c.run.WorkflowID, Step: s, Params: pm, Attempt: attempt,
		Principal:  contracts.Principal{Name: c.run.Trigger.Principal.Name, Source: stepSource(c.run.Trigger), ClientID: "wf-" + c.run.ID + "-" + s.ID},
		ApprovalID: st.ApprovalID, depth: c.depth, chain: append(append([]string(nil), c.run.Trigger.Chain...), c.run.WorkflowID),
		coord: c, env: env,
	}
	runCtx := c.ctx
	go func() {
		res := stepResult{id: s.ID}
		defer func() {
			if p := recover(); p != nil {
				res = stepResult{id: s.ID, failed: true, permanent: true, errMsg: fmt.Sprintf("panic: %v", p), errCode: "internal"}
				if runCtx.Err() != nil {
					res.aborted = true
				}
			}
			c.results <- res
		}()
		sctx, cancel := clock.WithTimeout(runCtx, c.e.clk, time.Duration(s.Timeout))
		defer cancel()
		var resolved map[string]any
		var plain []string
		var err error
		if spec.rawSecrets {
			resolved = secretsToRefs(pm).(map[string]any)
		} else {
			resolved, plain, err = c.e.resolveSecrets(sctx, pm)
		}
		x.Redact = plain
		var outs map[string]any
		if err == nil {
			x.Params = resolved
			outs, err = spec.exec(sctx, x)
		}
		if runCtx.Err() != nil {
			res.aborted = true
			return
		}
		if err != nil && errors.Is(sctx.Err(), context.DeadlineExceeded) {
			err = fmt.Errorf("step timed out after %s: %w", time.Duration(s.Timeout), err)
			res.errCode = "timeout"
		}
		res.outputs = scrubValue(outs, plain).(map[string]any)
		if err != nil {
			res.failed = true
			res.permanent = isPermanent(err)
			res.errMsg = scrubString(err.Error(), plain)
			if res.errCode == "" {
				res.errCode = errorCode(err)
			}
		}
	}()
}

func (c *coord) apply(r stepResult) {
	delete(c.running, r.id)
	if r.aborted {
		return
	}
	st := c.run.Steps[r.id]
	s := c.def.StepByID(r.id)
	st.Outputs = limitOutputs(r.outputs)
	if r.failed {
		c.failStep(r.id, r.errMsg, r.errCode, r.permanent)
		return
	}
	if len(s.Outputs) > 0 {
		env := c.env()
		env["result"] = st.Outputs
		merged := map[string]any{}
		for k, v := range st.Outputs {
			merged[k] = v
		}
		names := make([]string, 0, len(s.Outputs))
		for k := range s.Outputs {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, name := range names {
			v, err := expr.Render(s.Outputs[name], env)
			if err != nil {
				c.failStep(r.id, fmt.Sprintf("output %q: %v", name, err), "invalid_argument", true)
				return
			}
			merged[name] = scrubTokens(v)
		}
		st.Outputs = limitOutputs(merged)
	}
	switch s.Type {
	case "set_variable":
		for k, v := range st.Outputs {
			c.run.Vars[k] = v
		}
	case "condition", "branch":
		c.applyBranch(s, st.Outputs)
	}
	st.Status, st.FinishedAt = StepSucceeded, c.now()
	c.save()
	c.e.emit("workflow.step.succeeded", "info", c.run, r.id, "step succeeded", map[string]any{"attempt": st.Attempt})
}

// applyBranch skips the steps of non-selected branches.
func (c *coord) applyBranch(s *Step, outs map[string]any) {
	selected, _ := outs["branch"].(string)
	for name, ids := range branchLists(s) {
		if name == selected {
			continue
		}
		for _, id := range ids {
			if st := c.run.Steps[id]; st != nil && st.Status == StepPending {
				c.skip(id, fmt.Sprintf("branch %q of %q not taken", name, s.ID))
			}
		}
	}
}

// failStep records a failed attempt and applies retry / on_failure.
func (c *coord) failStep(id, msg, code string, permanent bool) {
	st := c.run.Steps[id]
	s := c.def.StepByID(id)
	st.Error, st.ErrorCode = msg, code
	if !permanent && s.Retry != nil && st.Attempt <= s.Retry.Max && !c.failing {
		st.Status = StepRetryWait
		st.NextAttemptAt = c.now().Add(s.Retry.delay(st.Attempt + 1))
		c.save()
		c.e.emit("workflow.step.retry", "warning", c.run, id, "step failed, retrying: "+msg,
			map[string]any{"attempt": st.Attempt, "next_attempt_at": st.NextAttemptAt})
		return
	}
	if st.Status != StepInterrupted {
		st.Status = StepFailed
	}
	st.FinishedAt = c.now()
	switch s.OnFailure {
	case OnFailureContinue:
		st.Handled = true
	case OnFailureGoto:
		target := c.run.Steps[s.Goto]
		if target.Status != StepPending || target.Activated || c.run.Gotos >= maxGotoTransition {
			c.failRun(fmt.Sprintf("step %q failed and its goto target %q was already used: %s", id, s.Goto, msg))
		} else {
			st.Handled = true
			target.Activated = true
			c.run.Gotos++
		}
	default:
		c.failRun(fmt.Sprintf("step %q failed: %s", id, msg))
	}
	c.save()
	c.e.emit("workflow.step.failed", "error", c.run, id, "step failed: "+msg,
		map[string]any{"attempt": st.Attempt, "error_code": code, "handled": st.Handled})
}

func (c *coord) failRun(msg string) {
	if !c.failing {
		c.failing = true
		c.run.Error = msg
	}
}

func (c *coord) finish() {
	for _, id := range c.order {
		st := c.run.Steps[id]
		if !st.Status.Terminal() {
			st.Status, st.Reason, st.FinishedAt = StepSkipped, "run failed", c.now()
		}
	}
	c.run.FinishedAt = c.now()
	if c.failing {
		c.run.Status = RunFailed
		c.save()
		c.e.emit("workflow.run.failed", "error", c.run, "", "run failed: "+c.run.Error, nil)
		return
	}
	c.run.Status = RunSucceeded
	c.save()
	c.e.emit("workflow.run.succeeded", "info", c.run, "", "run succeeded", nil)
}

// abort handles run-context cancellation: user cancel, run timeout or
// engine shutdown.
func (c *coord) abort() {
	for len(c.running) > 0 {
		select {
		case r := <-c.results:
			delete(c.running, r.id)
		case cp := <-c.checkpoints:
			c.applyCheckpoint(cp)
		}
	}
	cause := context.Cause(c.ctx)
	if !errors.Is(cause, errUserCancel) && !errors.Is(cause, errRunTimeout) {
		c.save() // engine shutdown: keep state resumable
		return
	}
	now := c.now()
	for _, id := range c.order {
		st := c.run.Steps[id]
		switch {
		case st.Status == StepRunning:
			st.Status, st.Error, st.FinishedAt = StepCancelled, cause.Error(), now
		case !st.Status.Terminal():
			st.Status, st.Reason, st.FinishedAt = StepSkipped, cause.Error(), now
		}
	}
	c.run.FinishedAt = now
	if errors.Is(cause, errRunTimeout) {
		c.run.Status = RunFailed
		c.run.Error = fmt.Sprintf("run exceeded timeout %s", time.Duration(c.def.Timeout))
		c.save()
		c.e.emit("workflow.run.failed", "error", c.run, "", c.run.Error, nil)
		return
	}
	c.run.Status = RunCancelled
	c.run.Error = "cancelled"
	c.save()
	c.e.emit("workflow.run.cancelled", "notice", c.run, "", "run cancelled", nil)
}

// renderParams renders a step's params; an inline macro definition is kept
// raw so its own templates are evaluated by the macro engine.
func renderParams(s *Step, env expr.Env) (map[string]any, error) {
	src := s.Params
	var rawMacro any
	if s.Type == "macro" {
		if m, ok := s.Params["macro"]; ok {
			src = make(map[string]any, len(s.Params))
			for k, v := range s.Params {
				if k != "macro" {
					src[k] = v
				}
			}
			rawMacro = m
		}
	}
	v, err := expr.RenderValue(src, env)
	if err != nil {
		return nil, err
	}
	pm, _ := v.(map[string]any)
	if pm == nil {
		pm = map[string]any{}
	}
	if rawMacro != nil {
		pm["macro"] = rawMacro
	}
	return pm, nil
}

// secretsToRefs replaces secret tokens with their references.
func secretsToRefs(v any) any {
	switch x := v.(type) {
	case string:
		s, _ := replaceTokens(x, func(ref string) (string, error) { return ref, nil })
		return s
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = secretsToRefs(e)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = secretsToRefs(e)
		}
		return l
	}
	return v
}

// permanentError marks an error as not retryable.
type permanentError struct{ err error }

func (p permanentError) Error() string { return p.err.Error() }
func (p permanentError) Unwrap() error { return p.err }

// Permanent wraps err so the engine does not retry it.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return permanentError{err}
}

func isPermanent(err error) bool {
	var pe permanentError
	if errors.As(err, &pe) {
		return true
	}
	var ve *ValidationError
	var mve *macro.ValidationError
	if errors.As(err, &ve) || errors.As(err, &mve) {
		return true
	}
	if errors.Is(err, macro.ErrApprovalDenied) || errors.Is(err, macro.ErrVendorMismatch) || errors.Is(err, errApprovalDenied) {
		return true
	}
	var ce *contracts.Error
	if errors.As(err, &ce) {
		switch ce.Code {
		case contracts.ErrRiskBlocked, contracts.ErrInvalid, contracts.ErrForbidden, contracts.ErrNotFound:
			return true
		}
	}
	return false
}

func errorCode(err error) string {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return string(ce.Code)
	}
	switch {
	case errors.Is(err, macro.ErrTimeout):
		return "timeout"
	case errors.Is(err, macro.ErrApprovalDenied), errors.Is(err, errApprovalDenied):
		return "approval_denied"
	}
	return "failed"
}

// ---- secrets ----

const tokenPrefix, tokenSuffix = "\x00secret:", "\x00"

func secretToken(ref string) string { return tokenPrefix + ref + tokenSuffix }

// forEachToken calls fn for each secret token in s and returns s with each
// token replaced by fn's result.
func replaceTokens(s string, fn func(ref string) (string, error)) (string, error) {
	if !strings.Contains(s, tokenPrefix) {
		return s, nil
	}
	var b strings.Builder
	for {
		i := strings.Index(s, tokenPrefix)
		if i < 0 {
			b.WriteString(s)
			return b.String(), nil
		}
		j := strings.Index(s[i+len(tokenPrefix):], tokenSuffix)
		if j < 0 {
			b.WriteString(s)
			return b.String(), nil
		}
		ref := s[i+len(tokenPrefix) : i+len(tokenPrefix)+j]
		v, err := fn(ref)
		if err != nil {
			return "", err
		}
		b.WriteString(s[:i])
		b.WriteString(v)
		s = s[i+len(tokenPrefix)+j+len(tokenSuffix):]
	}
}

// resolveSecrets replaces secret tokens in params with plaintext and returns
// the plaintexts for redaction.
func (e *Engine) resolveSecrets(ctx context.Context, params map[string]any) (map[string]any, []string, error) {
	cache := map[string]string{}
	var plain []string
	var rerr error
	var walk func(v any) any
	walk = func(v any) any {
		switch x := v.(type) {
		case string:
			out, err := replaceTokens(x, func(ref string) (string, error) {
				if p, ok := cache[ref]; ok {
					return p, nil
				}
				if e.cfg.Secrets == nil {
					return "", Permanent(contracts.Errf(contracts.ErrUnavailable, "no secret resolver configured"))
				}
				p, err := e.cfg.Secrets.ResolveSecret(ctx, ref)
				if err != nil {
					return "", fmt.Errorf("resolve secret %q: %w", ref, err)
				}
				cache[ref] = p
				plain = append(plain, p)
				return p, nil
			})
			if err != nil && rerr == nil {
				rerr = err
			}
			return out
		case map[string]any:
			m := make(map[string]any, len(x))
			for k, e := range x {
				m[k] = walk(e)
			}
			return m
		case []any:
			l := make([]any, len(x))
			for i, e := range x {
				l[i] = walk(e)
			}
			return l
		}
		return v
	}
	out := walk(params).(map[string]any)
	return out, plain, rerr
}

func scrubString(s string, plain []string) string {
	for _, p := range plain {
		if p != "" {
			s = strings.ReplaceAll(s, p, "***")
		}
	}
	s, _ = replaceTokens(s, func(string) (string, error) { return "***", nil })
	return s
}

func scrubValue(v any, plain []string) any {
	switch x := v.(type) {
	case nil:
		return map[string]any{}
	case string:
		return scrubString(x, plain)
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = scrubValue(e, plain)
			if m[k] == nil {
				m[k] = nil
			}
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = scrubValue(e, plain)
		}
		return l
	case []string:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = scrubString(e, plain)
		}
		return l
	case map[string]string:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = scrubString(e, plain)
		}
		return m
	}
	return v
}

func scrubTokens(v any) any {
	if v == nil {
		return nil
	}
	return scrubValue(v, nil)
}

// limitOutputs truncates long strings and bounds the serialized size.
func limitOutputs(m map[string]any) map[string]any {
	if m == nil {
		return map[string]any{}
	}
	var trunc func(v any) any
	trunc = func(v any) any {
		switch x := v.(type) {
		case string:
			if len(x) > MaxStringOutput {
				return x[len(x)-MaxStringOutput:]
			}
		case map[string]any:
			for k, e := range x {
				x[k] = trunc(e)
			}
		case []any:
			for i, e := range x {
				x[i] = trunc(e)
			}
		}
		return v
	}
	trunc(m)
	if b, err := jsonSize(m); err != nil || b > MaxOutputBytes {
		return map[string]any{"_truncated": true, "_error": "outputs exceed size limit"}
	}
	return m
}

// stepSource is the TX source of a run's steps: WORKFLOW, except that runs
// started from MCP keep Source MCP so MCP-scoped risk rules (ADR-024) apply
// to everything the workflow sends.
func stepSource(t Trigger) contracts.Source {
	if t.Principal.Source == contracts.SourceMCP {
		return contracts.SourceMCP
	}
	return contracts.SourceWorkflow
}
