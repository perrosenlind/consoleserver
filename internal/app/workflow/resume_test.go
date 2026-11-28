package workflow

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/macro/macrotest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestResumeAfterRestart(t *testing.T) {
	dir := t.TempDir()
	store1, err := OpenMemoryStore(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	h1 := newHarness(t, func(c *Config) { c.Store = store1 })
	started := make(chan struct{}, 2)
	h1.scripts.on("deploy", func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
		started <- struct{}{}
		<-ctx.Done()
		return ScriptResult{}, ctx.Err()
	})
	dep := script("deploy")
	dep.OnFailure, dep.Goto = OnFailureGoto, "rollback"
	w := step("w", "wait", map[string]any{"duration": "30s"})
	idem := script("probe")
	idem.Idempotent = boolp(true)
	h1.scripts.on("probe", func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
		started <- struct{}{}
		<-ctx.Done()
		return ScriptResult{}, ctx.Err()
	})
	d := def(dep, w, idem, script("after_w", "w"), script("verify", "deploy"), script("rollback"))
	r := h1.start(d, nil)
	<-started
	<-started
	h1.waitFor(r.ID, func(r *Run) bool {
		return r.Steps["deploy"].Status == StepRunning && r.Steps["w"].Status == StepRunning && r.Steps["probe"].Status == StepRunning
	})
	// Simulated crash/restart: stop the engine; state stays "running".
	h1.e.Close()
	snap, _ := store1.GetRun(context.Background(), r.ID)
	if snap.Status != RunRunning {
		t.Fatalf("after close: %s", snap.Status)
	}

	store2, err := OpenMemoryStore(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	h2 := newHarness(t, func(c *Config) { c.Store = store2 })
	n, err := h2.e.Resume(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("resume n=%d err=%v", n, err)
	}
	if n2, _ := h2.e.Resume(context.Background()); n2 != 0 {
		t.Fatal("double resume")
	}
	_ = h2.clk.BlockUntil(context.Background(), 1)
	h2.clk.Advance(30 * time.Second)
	fr := h2.wait(r.ID)
	want := map[string]StepStatus{"deploy": StepInterrupted, "verify": StepSkipped, "rollback": StepSucceeded,
		"w": StepSucceeded, "after_w": StepSucceeded, "probe": StepSucceeded}
	for id, st := range want {
		if status(fr, id) != st {
			t.Fatalf("%s=%s want %s", id, status(fr, id), st)
		}
	}
	if fr.Status != RunSucceeded || fr.Resumed != 1 || !strings.Contains(fr.Steps["deploy"].Error, "interrupted") {
		t.Fatalf("%s resumed=%d err=%q", fr.Status, fr.Resumed, fr.Steps["deploy"].Error)
	}
	if h2.scripts.n("deploy") != 0 || h2.scripts.n("probe") != 1 {
		t.Fatalf("deploy re-run=%d probe=%d", h2.scripts.n("deploy"), h2.scripts.n("probe"))
	}
	if fr.Steps["probe"].Attempt != 1 {
		t.Fatalf("idempotent attempt count %d", fr.Steps["probe"].Attempt)
	}
	if !h2.ev.has("workflow.run.resumed") || !h2.ev.has("workflow.step.interrupted") {
		t.Fatal(h2.ev.types())
	}
}

func TestResumeQueuedAndChildRuns(t *testing.T) {
	store := NewMemoryStore()
	ctx := context.Background()
	h := newHarness(t, func(c *Config) { c.Store = store })
	queued, _ := h.e.newRun(def(script("a")), nil, Trigger{})
	_ = store.SaveRun(ctx, queued)
	child, _ := h.e.newRun(def(script("c")), nil, Trigger{Type: "sub_workflow", ParentRunID: "parent"})
	child.Status = RunRunning
	_ = store.SaveRun(ctx, child)
	n, err := h.e.Resume(ctx)
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if r := h.wait(queued.ID); r.Status != RunSucceeded {
		t.Fatal(r.Status)
	}
	if r, _ := store.GetRun(ctx, child.ID); r.Status != RunFailed {
		t.Fatal("child run should be failed on resume")
	}
	// queue full during resume
	h2 := newHarness(t, func(c *Config) { c.Store = NewMemoryStore(); c.MaxQueuedRuns = 1; c.MaxConcurrentRuns = 1 })
	block := make(chan struct{})
	defer close(block)
	h2.scripts.on("hold", func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
		select {
		case <-block:
		case <-ctx.Done():
		}
		return ScriptResult{}, nil
	})
	hr := h2.start(def(script("hold")), nil)
	h2.waitFor(hr.ID, func(r *Run) bool { return r.Status == RunRunning })
	for i := 0; i < 2; i++ {
		q, _ := h2.e.newRun(def(script("a")), nil, Trigger{})
		q.CreatedAt = q.CreatedAt.Add(time.Duration(i) * time.Second)
		_ = h2.store.SaveRun(ctx, q)
	}
	if _, err := h2.e.Resume(ctx); err == nil {
		t.Fatal("want queue full")
	}
}

func TestApprovalNodeFlow(t *testing.T) {
	h := newHarness(t, nil)
	d := def(step("ok", "approval", map[string]any{"message": "deploy to ${inputs.dev}", "device": "fgt-a", "timeout": "1h"}), script("go", "ok"))
	d.Inputs = []Input{{Name: "dev", Type: InputDevice, Default: "fgt-a"}}
	r := h.start(d, nil)
	w := h.waitFor(r.ID, func(r *Run) bool { return r.Steps["ok"].ApprovalID != "" })
	id := w.Steps["ok"].ApprovalID
	for h.gate.waiters(id) == 0 {
		time.Sleep(time.Millisecond)
	}
	if req := h.gate.requests[0]; req.Message != "deploy to fgt-a" || req.RunID != r.ID || req.ExpiresIn != time.Hour {
		t.Fatalf("%+v", req)
	}
	h.gate.decide(id, contracts.ApprovalApproved)
	fr := h.wait(r.ID)
	if fr.Status != RunSucceeded || fr.Steps["ok"].Outputs["state"] != "approved" {
		t.Fatalf("%s %v", fr.Status, fr.Steps["ok"].Outputs)
	}
	// denied
	r = h.start(d, nil)
	w = h.waitFor(r.ID, func(r *Run) bool { return r.Steps["ok"].ApprovalID != "" })
	h.gate.decide(w.Steps["ok"].ApprovalID, contracts.ApprovalDenied)
	if fr := h.wait(r.ID); fr.Status != RunFailed || fr.Steps["ok"].ErrorCode != "approval_denied" || status(fr, "go") != StepSkipped {
		t.Fatalf("%+v", fr.Steps["ok"])
	}
	// expiry via fake clock
	r = h.start(d, nil)
	h.waitFor(r.ID, func(r *Run) bool { return r.Steps["ok"].ApprovalID != "" })
	_ = h.clk.BlockUntil(context.Background(), 1)
	h.clk.Advance(time.Hour)
	if fr := h.wait(r.ID); fr.Status != RunFailed || fr.Steps["ok"].Outputs["state"] != "expired" {
		t.Fatalf("%+v", fr.Steps["ok"])
	}
	// gate errors
	h.gate.reqErr = errors.New("queue down")
	if fr := h.run(d, nil); fr.Status != RunFailed || !strings.Contains(fr.Steps["ok"].Error, "queue down") {
		t.Fatal(fr.Steps["ok"].Error)
	}
	h.gate.reqErr = nil
	h.gate.waitErr = errors.New("lost")
	if fr := h.run(d, nil); fr.Status != RunFailed || !strings.Contains(fr.Steps["ok"].Error, "lost") {
		t.Fatal(fr.Steps["ok"].Error)
	}
	// no gate configured
	h2 := newHarness(t, func(c *Config) { c.Approvals = nil })
	if fr := h2.run(d, nil); fr.Steps["ok"].ErrorCode != "unavailable" {
		t.Fatal(fr.Steps["ok"].ErrorCode)
	}
}

func TestApprovalResumeWaitsOnSameID(t *testing.T) {
	dir := t.TempDir()
	s1, _ := OpenMemoryStore(dir, 0)
	h1 := newHarness(t, func(c *Config) { c.Store = s1 })
	d := def(step("ok", "approval", map[string]any{"message": "m"}))
	r := h1.start(d, nil)
	w := h1.waitFor(r.ID, func(r *Run) bool { return r.Steps["ok"].ApprovalID != "" })
	id := w.Steps["ok"].ApprovalID
	for h1.gate.waiters(id) == 0 {
		time.Sleep(time.Millisecond)
	}
	h1.e.Close()
	s2, _ := OpenMemoryStore(dir, 0)
	gate := newGate()
	gate.decide(id, contracts.ApprovalApproved)
	h2 := newHarness(t, func(c *Config) { c.Store = s2; c.Approvals = gate })
	if n, _ := h2.e.Resume(context.Background()); n != 1 {
		t.Fatal("resume")
	}
	fr := h2.wait(r.ID)
	if fr.Status != RunSucceeded || gate.nreq() != 0 || gate.waiters(id) != 1 {
		t.Fatalf("%s requests=%d", fr.Status, gate.nreq())
	}
}

func TestSendExpectTXAndRisk(t *testing.T) {
	h := newHarness(t, nil)
	h.broker.On("sess-fgt-a", macrotest.Rule{Match: "get system status", Reply: []string{"Version: FortiGate-60F v7.4.3\nSerial-Number: FT000001\nFGT # "}})
	se := step("status", "send_expect", map[string]any{"device": "fgt-a", "text": "get system status", "expect": `Serial-Number: (\S+)`, "timeout": "5s"})
	se.Outputs = map[string]string{"serial": "${capture(result.match, 'Serial-Number: (\\\\S+)')}"}
	r := h.run(def(se), nil)
	if r.Status != RunSucceeded || r.Steps["status"].Outputs["serial"] != "FT000001" || r.Steps["status"].Outputs["device"] != "fgt-a" {
		t.Fatalf("%s %s %v", r.Status, r.Error, r.Steps["status"].Outputs)
	}
	sent := h.broker.Sent()
	if len(sent) != 1 || sent[0].Data != "get system status\r" || sent[0].Principal.Source != contracts.SourceWorkflow ||
		!strings.HasPrefix(sent[0].Principal.ClientID, "wf-"+r.ID) {
		t.Fatalf("%+v", sent)
	}
	if at := h.broker.Attaches(); at[0].Source != contracts.SourceWorkflow {
		t.Fatal("attach source")
	}

	// risk_blocked: permanent failure, no retry
	h.broker.On("s-block", macrotest.Rule{Err: &contracts.Error{Code: contracts.ErrRiskBlocked, Message: "factory reset blocked"}})
	blk := step("x", "send_expect", map[string]any{"session_id": "s-block", "text": "execute factoryreset"})
	blk.Retry = &Retry{Max: 3}
	r = h.run(def(blk), nil)
	if r.Status != RunFailed || r.Steps["x"].ErrorCode != "risk_blocked" || r.Steps["x"].Attempt != 1 {
		t.Fatalf("%+v", r.Steps["x"])
	}

	// approval_required: wait via gate, then continue (broker sends the queued TX)
	h.broker.On("s-ap", macrotest.Rule{Once: true, Err: &contracts.Error{Code: contracts.ErrApprovalRequired, Details: map[string]any{"approval_id": "tx-1"}}})
	h.gate.decide("tx-1", contracts.ApprovalApproved)
	r = h.run(def(step("x", "send_expect", map[string]any{"session_id": "s-ap", "text": "execute reboot"})), nil)
	if r.Status != RunSucceeded || len(h.broker.SentData("s-ap")) != 1 {
		t.Fatalf("%s %s sent=%v", r.Status, r.Error, h.broker.SentData("s-ap"))
	}
	h.broker.On("s-ap2", macrotest.Rule{Err: &contracts.Error{Code: contracts.ErrApprovalRequired, Details: map[string]any{"approval_id": "tx-2"}}})
	h.gate.decide("tx-2", contracts.ApprovalDenied)
	r = h.run(def(step("x", "send_expect", map[string]any{"session_id": "s-ap2", "text": "execute reboot"})), nil)
	if r.Status != RunFailed || r.Steps["x"].ErrorCode != "approval_denied" {
		t.Fatalf("%+v", r.Steps["x"])
	}
	// expect timeout is retryable and reported as timeout
	r = h.start(def(step("x", "send_expect", map[string]any{"session_id": "quiet", "text": "x", "expect": "never", "timeout": "2s"})), nil)
	_ = h.clk.BlockUntil(context.Background(), 2)
	h.clk.Advance(2 * time.Second)
	if fr := h.wait(r.ID); fr.Steps["x"].ErrorCode != "timeout" {
		t.Fatalf("%+v", fr.Steps["x"])
	}
}

func TestSecretsNeverPersisted(t *testing.T) {
	dir := t.TempDir()
	store, _ := OpenMemoryStore(dir, 0)
	h := newHarness(t, func(c *Config) { c.Store = store })
	h.broker.On("s1", macrotest.Rule{Match: "S3cr3t-Pa55", Reply: []string{"echo S3cr3t-Pa55 accepted\n# "}})
	d := &Definition{ID: "wf", Name: "secret", Inputs: []Input{{Name: "pw", Type: InputSecret, Required: true}},
		Steps: []Step{
			step("login", "send_expect", map[string]any{"session_id": "s1", "text": "password ${inputs.pw}", "expect": "accepted"}),
			step("leak", "script", map[string]any{"script_id": "echo", "args": map[string]any{"pw": "${inputs.pw}", "list": []any{"${inputs.pw}"}}}, "login"),
		}}
	d.Steps[1].Outputs = map[string]string{"ref": "${inputs.pw}"}
	h.scripts.on("echo", func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
		pw := req.Args["pw"].(string)
		return ScriptResult{Stdout: "got " + pw, Outputs: map[string]any{"again": []string{pw}, "m": map[string]string{"k": pw}}}, errors.New("failed with " + pw)
	})
	r := h.run(d, map[string]any{"pw": "vault:admin"})
	if got := h.broker.SentData("s1"); len(got) != 1 || got[0] != "password S3cr3t-Pa55\r" {
		t.Fatalf("secret not delivered to device: %q", got)
	}
	if h.scripts.calls[0].Args["pw"] != "S3cr3t-Pa55" || h.scripts.calls[0].Args["list"].([]any)[0] != "S3cr3t-Pa55" {
		t.Fatal("secret not delivered to script")
	}
	if r.Inputs["pw"] != "vault:admin" {
		t.Fatalf("input should hold the reference: %v", r.Inputs["pw"])
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	for _, f := range files {
		b, _ := os.ReadFile(f)
		if strings.Contains(string(b), "S3cr3t-Pa55") {
			t.Fatalf("plaintext secret in snapshot %s", f)
		}
	}
	for _, ev := range h.ev.evs {
		if strings.Contains(ev.Message, "S3cr3t") {
			t.Fatalf("secret in event %+v", ev)
		}
	}
	if !strings.Contains(r.Steps["leak"].Error, "***") || !strings.Contains(r.Steps["login"].Outputs["output"].(string), "***") {
		t.Fatalf("%q %v", r.Steps["leak"].Error, r.Steps["login"].Outputs)
	}
	// unknown secret ref
	r = h.run(d, map[string]any{"pw": "vault:nope"})
	if r.Status != RunFailed || !strings.Contains(r.Steps["login"].Error, "resolve secret") {
		t.Fatal(r.Steps["login"].Error)
	}
	// no resolver
	h2 := newHarness(t, func(c *Config) { c.Secrets = nil })
	if r := h2.run(d, map[string]any{"pw": "vault:admin"}); r.Steps["login"].ErrorCode != "unavailable" {
		t.Fatal(r.Steps["login"].Error)
	}
}

func TestMacroNodeAndGroups(t *testing.T) {
	lib := fakeMacros{
		"status": {ID: "status", Vendor: "fortinet", Steps: []macro.Step{
			{Op: macro.OpSend, Text: "get system status"},
			{Op: macro.OpWaitFor, Pattern: `Hostname: (\S+)`, Regex: true, Var: "host", Timeout: contracts.Duration(5 * time.Second)},
		}},
	}
	h := newHarness(t, func(c *Config) { c.Macros = lib })
	for _, s := range []string{"sess-fgt-a", "sess-fgt-b"} {
		h.broker.On(s, macrotest.Rule{Reply: []string{"Hostname: H-" + s + "\n"}})
	}
	r := h.run(def(step("m", "macro", map[string]any{"macro_id": "status", "device_group": "lab", "parallelism": 2})), nil)
	if r.Status != RunSucceeded || r.Steps["m"].Outputs["succeeded"] != int64(2) {
		t.Fatalf("%s %s %v", r.Status, r.Error, r.Steps["m"].Outputs)
	}
	res := r.Steps["m"].Outputs["results"].([]any)
	if res[0].(map[string]any)["vars"].(map[string]any)["host"] != "H-sess-fgt-a" {
		t.Fatalf("%v", res)
	}
	// single device, vars override, inline macro
	inline := map[string]any{"id": "x", "steps": []any{map[string]any{"op": "send", "text": "hello ${vars.who}"}}}
	r = h.run(def(step("m", "macro", map[string]any{"macro": inline, "device": "fgt-a", "vars": map[string]any{"who": "${workflow.name}"}})), nil)
	if r.Status != RunSucceeded || h.broker.SentData("sess-fgt-a")[1] != "hello test\r" {
		t.Fatalf("%s %s %v", r.Status, r.Error, h.broker.SentData("sess-fgt-a"))
	}
	// library macro templates see params.inputs as inputs.*
	lib["cfg"] = &macro.Macro{ID: "cfg", Steps: []macro.Step{{Op: macro.OpSend, Text: "config ${inputs.iface}"}}}
	r = h.run(def(step("m", "macro", map[string]any{"macro_id": "cfg", "session_id": "s-in", "inputs": map[string]any{"iface": "port${1+1}"}})), nil)
	if r.Status != RunSucceeded || h.broker.SentData("s-in")[0] != "config port2\r" {
		t.Fatalf("%s %s %v", r.Status, r.Error, h.broker.SentData("s-in"))
	}
	imp, err := h.e.DryRun(context.Background(), def(step("m", "macro", map[string]any{"macro_id": "cfg", "session_id": "s-in", "inputs": map[string]any{"iface": "port1"}})), nil)
	if err != nil || len(imp.Commands) != 1 || imp.Commands[0].Text != "config port1" || imp.Commands[0].Unresolved {
		t.Fatalf("%v %+v", err, imp.Commands)
	}
	// vendor mismatch is permanent
	r = h.run(def(step("m", "macro", map[string]any{"macro_id": "status", "device": "sw-1"})), nil)
	if r.Status != RunFailed || !strings.Contains(r.Steps["m"].Error, "vendor") {
		t.Fatal(r.Steps["m"].Error)
	}
	// group with a failing member
	h.devices.groups["mixed"] = []string{"fgt-a", "sw-1"}
	r = h.run(def(step("m", "macro", map[string]any{"macro_id": "status", "device_group": "mixed"})), nil)
	if r.Status != RunFailed || r.Steps["m"].Outputs["failed"] != int64(1) {
		t.Fatalf("%v", r.Steps["m"].Outputs)
	}
	cases := []struct {
		name   string
		params map[string]any
		want   string
	}{
		{"unknown macro", map[string]any{"macro_id": "nope", "session_id": "s"}, "no macro"},
		{"empty group", map[string]any{"macro_id": "status", "device_group": "empty"}, "empty"},
		{"unknown group", map[string]any{"macro_id": "status", "device_group": "nope"}, "no group"},
		{"unknown device", map[string]any{"macro_id": "status", "device": "nope"}, "no device"},
		{"bad inline", map[string]any{"macro": map[string]any{"id": "x", "steps": []any{map[string]any{"op": "jump"}}}, "session_id": "s"}, "invalid macro"},
		{"bad parallelism", map[string]any{"macro_id": "status", "device_group": "lab", "parallelism": "x"}, "integer"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := def(step("m", "macro", c.params))
			if c.name == "bad inline" {
				// bypass static validation to exercise the runtime path
				r, _ := h.e.newRun(def(step("m", "macro", map[string]any{"macro_id": "status", "session_id": "s"})), nil, Trigger{})
				r.Definition.Steps[0].Params = c.params
				ctl := h.e.register(r.ID)
				_ = ctl
				_ = h.e.save(r)
				r = h.e.execute(r, 0)
				if !strings.Contains(r.Steps["m"].Error, c.want) {
					t.Fatal(r.Steps["m"].Error)
				}
				return
			}
			r := h.run(d, nil)
			if r.Status != RunFailed || !strings.Contains(r.Steps["m"].Error, c.want) {
				t.Fatal(r.Steps["m"].Error)
			}
		})
	}
	// session resolution failure
	h.devices.err = errors.New("no port")
	if r := h.run(def(step("m", "macro", map[string]any{"macro_id": "status", "device": "fgt-a"})), nil); !strings.Contains(r.Steps["m"].Error, "no port") {
		t.Fatal(r.Steps["m"].Error)
	}
	// missing deps
	h2 := newHarness(t, func(c *Config) { c.Macros = nil; c.Devices = nil; c.Broker = nil })
	for _, p := range []map[string]any{
		{"macro_id": "status", "session_id": "s"},
	} {
		if r := h2.run(def(step("m", "macro", p)), nil); r.Steps["m"].ErrorCode != "unavailable" {
			t.Fatal(r.Steps["m"].Error)
		}
	}
	h3 := newHarness(t, func(c *Config) { c.Macros = lib; c.Devices = nil })
	for _, p := range []map[string]any{
		{"macro_id": "status", "device": "fgt-a"},
		{"macro_id": "status", "device_group": "lab"},
	} {
		if r := h3.run(def(step("m", "macro", p)), nil); r.Steps["m"].ErrorCode != "unavailable" {
			t.Fatal(r.Steps["m"].Error)
		}
	}
	h4 := newHarness(t, func(c *Config) { c.Macros = nil })
	if r := h4.run(def(step("m", "macro", map[string]any{"macro_id": "status", "session_id": "s"})), nil); r.Steps["m"].ErrorCode != "unavailable" {
		t.Fatal(r.Steps["m"].Error)
	}
}

func boolp(b bool) *bool { return &b }
