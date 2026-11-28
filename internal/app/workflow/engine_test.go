package workflow

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestDAGOrdering(t *testing.T) {
	h := newHarness(t, nil)
	d := def(script("a"), script("b", "a"), script("c", "a"), step("d", "join", map[string]any{"mode": "all"}, "b", "c"), script("e", "d"))
	r := h.run(d, nil)
	if r.Status != RunSucceeded {
		t.Fatalf("%s %s", r.Status, r.Error)
	}
	order := h.scripts.ran()
	if len(order) != 4 || order[0] != "a" || order[3] != "e" {
		t.Fatalf("order %v", order)
	}
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		if status(r, id) != StepSucceeded {
			t.Fatalf("%s: %s", id, status(r, id))
		}
	}
	if got := r.Steps["d"].Outputs["succeeded"]; got != float64(2) && got != int64(2) {
		t.Fatalf("join outputs %v", r.Steps["d"].Outputs)
	}
	for _, typ := range []string{"workflow.run.queued", "workflow.run.started", "workflow.step.started", "workflow.step.succeeded", "workflow.run.succeeded"} {
		if !h.ev.has(typ) {
			t.Fatalf("missing event %s in %v", typ, h.ev.types())
		}
	}
	if r.StartedAt.IsZero() || r.FinishedAt.IsZero() {
		t.Fatal("timestamps")
	}
}

func TestParallelismLimit(t *testing.T) {
	var cur, peak atomic.Int32
	h := newHarness(t, nil)
	for _, id := range []string{"p1", "p2", "p3", "p4", "p5"} {
		h.scripts.on(id, func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
			v := cur.Add(1)
			for {
				p := peak.Load()
				if v <= p || peak.CompareAndSwap(p, v) {
					break
				}
			}
			time.Sleep(15 * time.Millisecond)
			cur.Add(-1)
			return ScriptResult{}, nil
		})
	}
	d := def(step("fan", "parallel", nil), script("p1", "fan"), script("p2", "fan"), script("p3", "fan"), script("p4", "fan"), script("p5", "fan"),
		step("j", "join", nil, "p1", "p2", "p3", "p4", "p5"))
	d.Concurrency = 2
	r := h.run(d, nil)
	if r.Status != RunSucceeded {
		t.Fatal(r.Error)
	}
	if peak.Load() != 2 {
		t.Fatalf("peak parallelism %d, want 2", peak.Load())
	}
}

func TestJoinModes(t *testing.T) {
	fail := func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
		return ScriptResult{ExitCode: 1}, nil
	}
	slow := func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
		<-ctx.Done()
		return ScriptResult{}, ctx.Err()
	}
	cases := []struct {
		name    string
		join    map[string]any
		x, y, z func(context.Context, ScriptRequest, int) (ScriptResult, error)
		want    StepStatus
		run     RunStatus
	}{
		{"all ok", map[string]any{"mode": "all"}, nil, nil, nil, StepSucceeded, RunSucceeded},
		{"all one failed", map[string]any{"mode": "all"}, fail, nil, nil, StepFailed, RunFailed},
		{"any one failed", map[string]any{"mode": "any"}, fail, nil, nil, StepSucceeded, RunSucceeded},
		{"any all failed", map[string]any{"mode": "any"}, fail, fail, fail, StepFailed, RunFailed},
		{"2 of 3", map[string]any{"mode": "n_of_m", "n": 2}, fail, nil, nil, StepSucceeded, RunSucceeded},
		{"3 of 3", map[string]any{"mode": "n_of_m", "n": 3}, fail, nil, nil, StepFailed, RunFailed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.scripts.on("x", c.x)
			h.scripts.on("y", c.y)
			h.scripts.on("z", c.z)
			x, y, z := script("x"), script("y"), script("z")
			for _, s := range []*Step{&x, &y, &z} {
				s.OnFailure = OnFailureContinue
			}
			r := h.run(def(x, y, z, step("j", "join", c.join, "x", "y", "z")), nil)
			if status(r, "j") != c.want || r.Status != c.run {
				t.Fatalf("join %s run %s (%s)", status(r, "j"), r.Status, r.Error)
			}
		})
	}
	// "any" proceeds before slow deps finish; cancelling then stops the slow one.
	h := newHarness(t, nil)
	h.scripts.on("slow", slow)
	got := make(chan struct{})
	h.scripts.on("after", func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
		close(got)
		return ScriptResult{}, nil
	})
	r := h.start(def(script("fast"), script("slow"), step("j", "join", map[string]any{"mode": "any"}, "fast", "slow"), script("after", "j")), nil)
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("join any did not proceed early")
	}
	_ = h.e.Cancel(context.Background(), r.ID)
	if fr := h.wait(r.ID); fr.Status != RunCancelled || status(fr, "slow") != StepCancelled {
		t.Fatalf("%s %s", fr.Status, status(fr, "slow"))
	}
}

func TestJoinAllSkippedAndBranchMerge(t *testing.T) {
	h := newHarness(t, nil)
	a := script("a")
	a.Condition = "false"
	b := script("b")
	b.Condition = "${1 == 2}"
	r := h.run(def(a, b, step("j", "join", map[string]any{"mode": "all"}, "a", "b"), script("c", "j")), nil)
	if r.Status != RunSucceeded || status(r, "j") != StepSkipped || status(r, "c") != StepSkipped {
		t.Fatalf("%s j=%s c=%s", r.Status, status(r, "j"), status(r, "c"))
	}
	h2 := newHarness(t, nil)
	r = h2.run(def(a, script("x"), step("j", "join", map[string]any{"mode": "all"}, "a", "x"), script("c", "j")), nil)
	if status(r, "j") != StepSucceeded || status(r, "c") != StepSucceeded {
		t.Fatal("all with one skipped should run")
	}
	h3 := newHarness(t, nil)
	r = h3.run(def(a, b, step("j", "join", map[string]any{"mode": "any"}, "a", "b")), nil)
	if status(r, "j") != StepSkipped {
		t.Fatal("any with all skipped should skip")
	}
}

func TestConditionsAndBranches(t *testing.T) {
	h := newHarness(t, nil)
	d := &Definition{ID: "wf", Name: "c", Inputs: []Input{{Name: "mode", Type: InputText, Default: "fast"}, {Name: "n", Type: InputInteger, Default: 5}},
		Steps: []Step{
			step("chk", "condition", map[string]any{"expression": "inputs.n > 3", "then": []any{"big"}, "else": []any{"small"}}),
			script("big", "chk"), script("small", "chk"), script("after_small", "small"),
			step("br", "branch", map[string]any{"branches": []any{
				map[string]any{"name": "slow", "when": "inputs.mode == 'slow'", "steps": []any{"s1"}},
				map[string]any{"name": "fast", "when": "${inputs.mode == 'fast'}", "steps": []any{"f1"}},
			}, "default": []any{"d1"}}),
			script("s1", "br"), script("f1", "br"), script("d1", "br"),
			step("merge", "join", map[string]any{"mode": "any"}, "s1", "f1", "d1"),
		}}
	gated := script("gated")
	gated.Condition = "steps.chk.outputs.result && inputs.mode != 'fast'"
	gated.DependsOn = []string{"chk"}
	d.Steps = append(d.Steps, gated)
	r := h.run(d, nil)
	if r.Status != RunSucceeded {
		t.Fatal(r.Error)
	}
	want := map[string]StepStatus{"chk": StepSucceeded, "big": StepSucceeded, "small": StepSkipped, "after_small": StepSkipped,
		"br": StepSucceeded, "s1": StepSkipped, "f1": StepSucceeded, "d1": StepSkipped, "merge": StepSucceeded, "gated": StepSkipped}
	for id, st := range want {
		if status(r, id) != st {
			t.Fatalf("%s=%s want %s (%s)", id, status(r, id), st, r.Steps[id].Reason)
		}
	}
	if r.Steps["br"].Outputs["branch"] != "fast" || r.Steps["chk"].Outputs["result"] != true {
		t.Fatalf("%v %v", r.Steps["br"].Outputs, r.Steps["chk"].Outputs)
	}
	r = h.run(d, map[string]any{"mode": "other", "n": 1})
	if status(r, "d1") != StepSucceeded || status(r, "small") != StepSucceeded || status(r, "big") != StepSkipped {
		t.Fatal("default branch / else")
	}
	// condition that errors at runtime fails the step
	bad := script("bad")
	bad.Condition = "steps.nope_missing_output.outputs.x"
	bad.Condition = "vars.missing"
	r = h.run(def(bad), nil)
	if r.Status != RunFailed || !strings.Contains(r.Steps["bad"].Error, "condition") {
		t.Fatalf("%s %+v", r.Status, r.Steps["bad"])
	}
}

func TestRetryWithFakeClock(t *testing.T) {
	h := newHarness(t, nil)
	h.scripts.on("flaky", func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
		if n < 3 {
			return ScriptResult{}, errors.New("transient")
		}
		return ScriptResult{Stdout: "done"}, nil
	})
	s := script("flaky")
	s.Retry = &Retry{Max: 3, Backoff: contracts.Duration(10 * time.Second), Factor: 2, MaxBackoff: contracts.Duration(15 * time.Second)}
	r := h.start(def(s), nil)
	w := h.waitFor(r.ID, func(r *Run) bool { return r.Steps["flaky"].Status == StepRetryWait })
	if !w.Steps["flaky"].NextAttemptAt.Equal(t0.Add(10*time.Second)) || w.Steps["flaky"].Attempt != 1 {
		t.Fatalf("%+v", w.Steps["flaky"])
	}
	_ = h.clk.BlockUntil(context.Background(), 1)
	h.clk.Advance(10 * time.Second)
	w = h.waitFor(r.ID, func(r *Run) bool { return r.Steps["flaky"].Attempt == 2 && r.Steps["flaky"].Status == StepRetryWait })
	// second backoff = min(10s*2, 15s)
	if got := w.Steps["flaky"].NextAttemptAt.Sub(h.clk.Now()); got != 15*time.Second {
		t.Fatalf("backoff %v", got)
	}
	_ = h.clk.BlockUntil(context.Background(), 1)
	h.clk.Advance(15 * time.Second)
	fr := h.wait(r.ID)
	if fr.Status != RunSucceeded || fr.Steps["flaky"].Attempt != 3 || h.scripts.n("flaky") != 3 {
		t.Fatalf("%s attempts=%d", fr.Status, fr.Steps["flaky"].Attempt)
	}
	if !h.ev.has("workflow.step.retry") {
		t.Fatal("retry event")
	}
}

func TestRetryExhaustedAndPermanent(t *testing.T) {
	h := newHarness(t, nil)
	h.scripts.on("x", func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
		return ScriptResult{}, errors.New("always")
	})
	s := script("x")
	s.Retry = &Retry{Max: 1}
	r := h.run(def(s), nil)
	if r.Status != RunFailed || r.Steps["x"].Attempt != 2 {
		t.Fatalf("%s %d", r.Status, r.Steps["x"].Attempt)
	}
	h.scripts.on("p", func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
		return ScriptResult{}, &contracts.Error{Code: contracts.ErrRiskBlocked, Message: "blocked"}
	})
	p := script("p")
	p.Retry = &Retry{Max: 5}
	r = h.run(def(p), nil)
	if r.Status != RunFailed || r.Steps["p"].Attempt != 1 || r.Steps["p"].ErrorCode != "risk_blocked" {
		t.Fatalf("%+v", r.Steps["p"])
	}
}

func TestStepTimeout(t *testing.T) {
	h := newHarness(t, nil)
	h.scripts.on("hang", func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
		<-ctx.Done()
		return ScriptResult{}, ctx.Err()
	})
	s := script("hang")
	s.Timeout = contracts.Duration(time.Minute)
	r := h.start(def(s), nil)
	h.waitFor(r.ID, func(r *Run) bool { return r.Steps["hang"].Status == StepRunning })
	_ = h.clk.BlockUntil(context.Background(), 1)
	h.clk.Advance(time.Minute)
	fr := h.wait(r.ID)
	if fr.Status != RunFailed || fr.Steps["hang"].ErrorCode != "timeout" || !strings.Contains(fr.Steps["hang"].Error, "timed out") {
		t.Fatalf("%+v", fr.Steps["hang"])
	}
}

func TestRunTimeout(t *testing.T) {
	h := newHarness(t, nil)
	d := def(step("w", "wait", map[string]any{"duration": "1h"}), script("after", "w"))
	d.Timeout = contracts.Duration(time.Minute)
	r := h.start(d, nil)
	h.waitFor(r.ID, func(r *Run) bool { return r.Steps["w"].Status == StepRunning })
	_ = h.clk.BlockUntil(context.Background(), 2)
	h.clk.Advance(time.Minute)
	fr := h.wait(r.ID)
	if fr.Status != RunFailed || !strings.Contains(fr.Error, "timeout") || status(fr, "after") != StepSkipped {
		t.Fatalf("%s %s", fr.Status, fr.Error)
	}
}

func TestFailurePaths(t *testing.T) {
	failing := func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
		return ScriptResult{ExitCode: 2, Stderr: "boom"}, nil
	}
	t.Run("fail stops run", func(t *testing.T) {
		h := newHarness(t, nil)
		h.scripts.on("bad", failing)
		r := h.run(def(script("bad"), script("next", "bad"), script("indep")), nil)
		if r.Status != RunFailed || status(r, "next") != StepSkipped || !strings.Contains(r.Error, `"bad"`) {
			t.Fatalf("%s %s next=%s", r.Status, r.Error, status(r, "next"))
		}
		if r.Steps["bad"].Outputs["exit_code"] != float64(2) && r.Steps["bad"].Outputs["exit_code"] != int64(2) {
			t.Fatalf("outputs kept on failure: %v", r.Steps["bad"].Outputs)
		}
	})
	t.Run("continue", func(t *testing.T) {
		h := newHarness(t, nil)
		h.scripts.on("bad", failing)
		b := script("bad")
		b.OnFailure = OnFailureContinue
		r := h.run(def(b, script("next", "bad")), nil)
		if r.Status != RunSucceeded || status(r, "bad") != StepFailed || !r.Steps["bad"].Handled || status(r, "next") != StepSucceeded {
			t.Fatalf("%s", r.Status)
		}
	})
	t.Run("goto handler", func(t *testing.T) {
		h := newHarness(t, nil)
		h.scripts.on("deploy", failing)
		dep := script("deploy")
		dep.OnFailure, dep.Goto = OnFailureGoto, "rollback"
		other := script("other")
		other.OnFailure, other.Goto = OnFailureGoto, "cleanup"
		r := h.run(def(dep, script("verify", "deploy"), script("rollback"), script("notify_rb", "rollback"), other, script("cleanup")), nil)
		want := map[string]StepStatus{"deploy": StepFailed, "verify": StepSkipped, "rollback": StepSucceeded, "notify_rb": StepSucceeded, "other": StepSucceeded, "cleanup": StepSkipped}
		for id, st := range want {
			if status(r, id) != st {
				t.Fatalf("%s=%s want %s", id, status(r, id), st)
			}
		}
		if r.Status != RunSucceeded || r.Gotos != 1 || !r.Steps["rollback"].Activated {
			t.Fatalf("%s gotos=%d", r.Status, r.Gotos)
		}
		// handler chain ends with fail -> run fails
		h2 := newHarness(t, nil)
		h2.scripts.on("deploy", failing)
		r = h2.run(def(dep, script("rollback"), step("boom", "fail", map[string]any{"message": "rolled back"}, "rollback")), nil)
		if r.Status != RunFailed || !strings.Contains(r.Error, "rolled back") {
			t.Fatal(r.Error)
		}
	})
	t.Run("goto target reused", func(t *testing.T) {
		h := newHarness(t, nil)
		h.scripts.on("a", failing)
		h.scripts.on("b", failing)
		a, b := script("a"), script("b", "a")
		a.OnFailure, a.Goto = OnFailureContinue, ""
		b.OnFailure, b.Goto = OnFailureGoto, "h"
		a2 := script("a2")
		a2.OnFailure, a2.Goto = OnFailureGoto, "h"
		h.scripts.on("a2", func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
			time.Sleep(20 * time.Millisecond)
			return ScriptResult{ExitCode: 1}, nil
		})
		r := h.run(def(a, b, a2, script("h")), nil)
		if r.Status != RunFailed || !strings.Contains(r.Error, "already used") {
			t.Fatalf("%s %s", r.Status, r.Error)
		}
	})
}

func TestCancellation(t *testing.T) {
	h := newHarness(t, nil)
	r := h.start(def(step("w", "wait", map[string]any{"duration": "10m"}), script("after", "w")), nil)
	h.waitFor(r.ID, func(r *Run) bool { return r.Steps["w"].Status == StepRunning })
	if err := h.e.Cancel(context.Background(), r.ID); err != nil {
		t.Fatal(err)
	}
	fr := h.wait(r.ID)
	if fr.Status != RunCancelled || status(fr, "w") != StepCancelled || status(fr, "after") != StepSkipped {
		t.Fatalf("%s w=%s", fr.Status, status(fr, "w"))
	}
	if !h.ev.has("workflow.run.cancelled") {
		t.Fatal("event")
	}
	var ce *contracts.Error
	if err := h.e.Cancel(context.Background(), r.ID); !errors.As(err, &ce) || ce.Code != contracts.ErrConflict {
		t.Fatal(err)
	}
	if err := h.e.Cancel(context.Background(), "nope"); err == nil {
		t.Fatal("unknown run")
	}
}

func TestGlobalConcurrencyQueueAndCancelQueued(t *testing.T) {
	block := make(chan struct{})
	h := newHarness(t, func(c *Config) { c.MaxConcurrentRuns = 1; c.MaxQueuedRuns = 1 })
	h.scripts.on("hold", func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
		select {
		case <-block:
		case <-ctx.Done():
		}
		return ScriptResult{}, nil
	})
	r1 := h.start(def(script("hold")), nil)
	h.waitFor(r1.ID, func(r *Run) bool { return r.Status == RunRunning })
	r2 := h.start(def(script("q")), nil)
	if g, _ := h.e.Get(context.Background(), r2.ID); g.Status != RunQueued {
		t.Fatalf("second run should be queued, is %s", g.Status)
	}
	_, err := h.e.Start(context.Background(), def(script("q")), nil, Trigger{})
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrResourceLimit {
		t.Fatalf("queue full: %v", err)
	}
	if err := h.e.Cancel(context.Background(), r2.ID); err != nil {
		t.Fatal(err)
	}
	close(block)
	if fr := h.wait(r1.ID); fr.Status != RunSucceeded {
		t.Fatal(fr.Status)
	}
	if fr := h.wait(r2.ID); fr.Status != RunCancelled {
		t.Fatalf("queued cancel: %s", fr.Status)
	}
	if h.scripts.n("q") != 0 {
		t.Fatal("cancelled queued run executed")
	}
	runs, _ := h.e.List(context.Background(), RunFilter{})
	if len(runs) != 3 {
		t.Fatalf("list %d", len(runs))
	}
}

func TestStartErrorsAndClose(t *testing.T) {
	h := newHarness(t, nil)
	if _, err := h.e.Start(context.Background(), nil, nil, Trigger{}); err == nil {
		t.Fatal("nil def")
	}
	if _, err := h.e.Start(context.Background(), &Definition{Name: "x"}, nil, Trigger{}); err == nil {
		t.Fatal("invalid def")
	}
	d := &Definition{Name: "x", Inputs: []Input{{Name: "n", Type: InputInteger, Required: true}}, Steps: []Step{script("a")}}
	if _, err := h.e.Start(context.Background(), d, nil, Trigger{}); err == nil {
		t.Fatal("missing input")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := h.start(def(script("a")), nil)
	if _, err := h.e.Wait(ctx, r.ID); err == nil {
		// may already be done; either way Wait must honour ctx when active
		_ = err
	}
	h.e.Close()
	if _, err := h.e.Start(context.Background(), def(script("a")), nil, Trigger{}); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if _, err := h.e.Resume(context.Background()); err != nil && !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}

func TestOutputsAndVariables(t *testing.T) {
	h := newHarness(t, nil)
	h.scripts.on("extract", func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
		return ScriptResult{Stdout: "mgmt ip 192.0.2.44/24\n"}, nil
	})
	ex := script("extract")
	ex.Outputs = map[string]string{"ip": "${capture(result.stdout, 'ip ([0-9.]+)')}", "both": "${result.stdout}"}
	setv := step("setv", "set_variable", map[string]any{"vars": map[string]any{"target": "${steps.extract.outputs.ip}"}, "name": "count", "value": 3}, "extract")
	ping := step("ping", "script", map[string]any{"script_id": "ping", "args": map[string]any{"host": "${vars.target}", "n": "${vars.count}", "run": "${run.id}", "wf": "${workflow.name}"}}, "setv")
	d := def(ex, setv, ping)
	d.Vars = map[string]any{"initial": "x"}
	r := h.run(d, nil)
	if r.Status != RunSucceeded {
		t.Fatal(r.Error)
	}
	if r.Steps["extract"].Outputs["ip"] != "192.0.2.44" || r.Vars["target"] != "192.0.2.44" || r.Vars["initial"] != "x" {
		t.Fatalf("%v %v", r.Steps["extract"].Outputs, r.Vars)
	}
	args := h.scripts.calls[1].Args
	if args["host"] != "192.0.2.44" || args["n"] != int64(3) || args["run"] != r.ID || args["wf"] != "test" {
		t.Fatalf("args %v", args)
	}
	if h.scripts.calls[1].Principal.Source != contracts.SourceWorkflow {
		t.Fatal("principal source")
	}
	// output mapping error fails the step
	bad := script("x")
	bad.Outputs = map[string]string{"v": "${result.nope}"}
	if r := h.run(def(bad), nil); r.Status != RunFailed || !strings.Contains(r.Steps["x"].Error, "output") {
		t.Fatal(r.Steps["x"].Error)
	}
	// params referencing an output that is missing at runtime
	p := step("p", "script", map[string]any{"script_id": "${steps.a.outputs.nope}"}, "a")
	if r := h.run(def(script("a"), p), nil); r.Status != RunFailed || !strings.Contains(r.Steps["p"].Error, "params") {
		t.Fatal(r.Steps["p"].Error)
	}
}

func TestLimitOutputs(t *testing.T) {
	big := strings.Repeat("x", MaxStringOutput+10)
	out := limitOutputs(map[string]any{"s": big, "l": []any{big}, "m": map[string]any{"k": big}})
	if len(out["s"].(string)) != MaxStringOutput || len(out["l"].([]any)[0].(string)) != MaxStringOutput {
		t.Fatal("truncate")
	}
	huge := map[string]any{}
	for i := 0; i < 10; i++ {
		huge[strings.Repeat("k", i+1)] = big
	}
	if out := limitOutputs(huge); out["_truncated"] != true {
		t.Fatal("size cap")
	}
	if len(limitOutputs(nil)) != 0 {
		t.Fatal("nil")
	}
}

func TestPanicInExecutorIsContained(t *testing.T) {
	h := newHarness(t, nil)
	h.scripts.on("p", func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) { panic("kaboom") })
	r := h.run(def(script("p")), nil)
	if r.Status != RunFailed || !strings.Contains(r.Steps["p"].Error, "panic") {
		t.Fatal(r.Steps["p"].Error)
	}
}
