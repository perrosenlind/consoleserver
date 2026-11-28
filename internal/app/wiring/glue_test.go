package wiring

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/apitest"
	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/app/script"
	"github.com/perrosenlind/consoleserver/internal/app/trigger"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestServiceGlue(t *testing.T) {
	a, fb, _ := build(t)
	s := a.Services
	ctx := context.Background()
	p := contracts.Principal{Name: "anonymous", Source: contracts.SourceWorkflow}

	// scripts
	sc, err := s.Scripts.SaveScript(ctx, script.Script{Name: "hello", Language: script.LangShell, Body: "echo hi"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := scriptRunner{s.Scripts}.RunScript(ctx, workflow.ScriptRequest{ScriptID: sc.ID, Timeout: 30 * time.Second, Principal: p})
	if err != nil || !strings.Contains(res.Stdout, "hi") || res.ExitCode != 0 {
		t.Fatal(res, err)
	}
	if _, err := (scriptRunner{s.Scripts}).RunScript(ctx, workflow.ScriptRequest{ScriptID: "nope", Principal: p}); err == nil {
		t.Fatal("missing script")
	}
	fail, _ := s.Scripts.SaveScript(ctx, script.Script{Name: "fail", Language: script.LangShell, Body: "exit 3"})
	if r, _ := (scriptRunner{s.Scripts}).RunScript(ctx, workflow.ScriptRequest{ScriptID: fail.ID, Principal: p}); r.ExitCode != 3 {
		t.Fatal(r)
	}

	// transfers: invalid request rejected by the job manager (no network)
	if _, err := (transferRunner{s.Transfers}).Transfer(ctx, workflow.TransferRequest{Protocol: "gopher", Direction: "get", Principal: p}); err == nil {
		t.Fatal("bad protocol accepted")
	}

	// config manager: unknown device / missing candidate
	cm := configManager{svc: s.Config, read: s.Files.ReadText}
	if _, err := cm.Capture(ctx, workflow.ConfigCaptureRequest{DeviceID: "nope", Principal: p}); err == nil {
		t.Fatal("capture unknown device")
	}
	if _, err := cm.PreviewDeploy(ctx, workflow.ConfigDeployRequest{DeviceID: "d1", ConfigPath: "configs/none.conf", Principal: p}); err == nil {
		t.Fatal("preview missing file")
	}
	if _, err := cm.Deploy(ctx, workflow.ConfigDeployRequest{DeviceID: "d1", ConfigPath: "configs/none.conf", Principal: p}); err == nil {
		t.Fatal("deploy missing file")
	}

	// notify: unknown target
	if err := (workflowNotifier{s.Notify}).Notify(ctx, workflow.Notification{Channel: "nope", Title: "t", Message: "m"}); err == nil {
		t.Fatal("unknown channel")
	}

	// approvals glue
	st := s.Risk.Approvals()
	aq := approvalQueue{st}
	ap, err := aq.Create(ctx, contracts.Approval{Source: contracts.SourceMCP, Action: "config.apply", RuleID: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := aq.Get(ctx, ap.ID); err != nil || got.State != contracts.ApprovalPending {
		t.Fatal(got, err)
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		_, _ = st.Approve(context.Background(), ap.ID, "anonymous@WEB")
	}()
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if state, err := (approvalWaiter{st}).WaitApproval(wctx, ap.ID); err != nil || state != contracts.ApprovalApproved {
		t.Fatal(state, err)
	}

	// vault putter
	id, err := vaultPutter{s.Vault}.PutSecret(ctx, "tls-key-test", "generic", []byte("not-a-real-key"))
	if err != nil || id == "" {
		t.Fatal(id, err)
	}

	// plugin MCP bridge (no plugins enabled)
	pt := pluginTools{s.Plugins}
	tools := pt.Tools()
	r, err := tools[0].Handler(ctx, mcp.Call{Principal: contracts.Principal{Source: contracts.SourceMCP}})
	if err != nil || r.IsError {
		t.Fatal(r, err)
	}
	args, _ := json.Marshal(map[string]any{"plugin_id": "nope", "tool": "x"})
	if r, err := tools[1].Handler(ctx, mcp.Call{Args: args}); err != nil || !r.IsError {
		t.Fatal(r, err)
	}
	if _, err := tools[1].Handler(ctx, mcp.Call{Args: json.RawMessage(`{"bogus":1}`)}); err == nil {
		t.Fatal("bad args")
	}

	// trigger runners
	tm := triggerMacros{store: s.FlowStore.Macros, runner: &macro.Runner{Broker: fb}}
	if _, err := tm.RunMacro(ctx, "nope", "s1", nil, p); err == nil {
		t.Fatal("unknown macro")
	}
	m, err := macro.Parse([]byte("id: hello\nname: Hello\nsteps:\n  - op: send\n    text: show version\n"))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := s.FlowStore.Macros.Create(ctx, m, true)
	if err != nil {
		t.Fatal(err)
	}
	sid := fb.AddSession(contracts.KindShell, "local")
	if runID, err := tm.RunMacro(ctx, rec.Macro.ID, sid, map[string]string{"a": "b"}, p); err != nil || runID == "" {
		t.Fatal(runID, err)
	}
	tf := triggerFlows{engine: s.Workflows, defs: s.FlowStore.Workflows}
	if _, err := tf.RunWorkflow(ctx, trigger.WorkflowRunRequest{WorkflowID: "nope"}); err == nil {
		t.Fatal("unknown workflow")
	}
	def, err := workflow.Parse([]byte(`{"id":"wf1","name":"noop","steps":[{"id":"a","type":"delay","params":{"duration":"1ms"}}]}`))
	if err == nil {
		if _, err := s.FlowStore.Workflows.Create(ctx, def, true); err == nil {
			if id, err := tf.RunWorkflow(ctx, trigger.WorkflowRunRequest{WorkflowID: def.ID}); err != nil || id == "" {
				t.Logf("workflow run: %v", err)
			}
		}
	}
	// wait until the async macro run touched the broker
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && len(fb.TXRequests()) == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if txs := fb.TXRequests(); len(txs) == 0 || txs[0].Principal.Source != contracts.SourceTrigger {
		t.Fatalf("macro TX not attributed to TRIGGER: %+v", txs)
	}
}

func TestSeedTriggers(t *testing.T) {
	a, _, d := build(t)
	ctx := context.Background()
	ts, err := a.Services.Stores.Triggers.LoadTriggers(ctx)
	if err != nil || len(ts) != len(trigger.DefaultTriggers()) {
		t.Fatalf("seeded %d err %v", len(ts), err)
	}
	// deleting a default sticks: seeding does not run again
	if err := a.Services.Stores.Triggers.DeleteTrigger(ctx, ts[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := seedTriggers(ctx, d, a.Services.Stores.Triggers); err != nil {
		t.Fatal(err)
	}
	if again, _ := a.Services.Stores.Triggers.LoadTriggers(ctx); len(again) != len(ts)-1 {
		t.Fatal(len(again))
	}
}

func TestLiveFirstLogs(t *testing.T) {
	a, fb, _ := build(t)
	ctx := context.Background()
	l := liveFirstLogs{b: fb, stored: a.Services.Logs.LogExporter()}
	sid := fb.AddSession(contracts.KindSerial, "a1")
	rc, _, err := l.ExportLog(ctx, sid, time.Time{}, time.Time{}, "text")
	if err != nil {
		t.Fatal(err)
	}
	rc.Close()
	if !strings.Contains(strings.Join(fb.Calls(), ","), "GetSession") {
		t.Fatal(fb.Calls())
	}
	if _, _, err := l.ExportLog(ctx, "nope", time.Time{}, time.Time{}, "asciicast"); err == nil {
		t.Fatal("asciicast for unknown session")
	}
	if _, _, err := l.ResolveRange(ctx, sid, time.Time{}, time.Time{}, "missing", ""); err == nil {
		t.Fatal("unknown bookmark")
	}
}

func TestMirrorBrokerApprovals(t *testing.T) {
	a, fb, _ := build(t)
	src := &fakeBroker{FakeBroker: apitest.NewFakeBroker()} // separate from the app's own mirror
	src.held = []contracts.Approval{{ID: "b-1", SessionID: "s1", Source: contracts.SourceWeb, Action: "send", RuleID: "r1",
		State: contracts.ApprovalPending, ExpiresAt: time.Now().Add(time.Minute), Context: map[string]any{"line": "reload"}}}
	st := a.Services.Risk.Approvals()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { mirrorBrokerApprovals(ctx, src, st, 5*time.Millisecond, quiet()); close(done) }()
	var mirrored contracts.Approval
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		l, _ := st.List(context.Background(), risk.ListFilter{State: contracts.ApprovalPending})
		n := 0
		for _, ap := range l {
			if ap.Context[ctxBrokerApproval] == "b-1" {
				mirrored = ap
				n++
			}
		}
		if n > 1 {
			t.Fatal("duplicated")
		}
		if n == 1 {
			time.Sleep(30 * time.Millisecond) // several more ticks: still one
			l, _ = st.List(context.Background(), risk.ListFilter{State: contracts.ApprovalPending})
			cnt := 0
			for _, ap := range l {
				if ap.Context[ctxBrokerApproval] == "b-1" {
					cnt++
				}
			}
			if cnt != 1 {
				t.Fatal("duplicated after ticks", cnt)
			}
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if mirrored.ID == "" || brokerApprovalID(mirrored) != "b-1" || brokerApprovalID(contracts.Approval{ID: "x"}) != "x" {
		t.Fatal(mirrored)
	}
	// deciding the mirror notifies the broker with the broker's id
	mirrored.State = contracts.ApprovalApproved
	if err := (approvalNotifier{b: fb, log: quiet()}).NotifyDecision(context.Background(), mirrored); err != nil {
		t.Fatal(err)
	}
	if fb.decisions[len(fb.decisions)-1] != "s1/b-1=approved" {
		t.Fatal(fb.decisions)
	}
}

func TestSecretExists(t *testing.T) {
	a, _, _ := build(t)
	id, err := vaultPutter{a.Services.Vault}.PutSecret(context.Background(), "wf-secret", "generic", []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	f := secretExists(a.Services.Vault)
	if !f(context.Background(), id) || !f(context.Background(), "vault:"+id) || f(context.Background(), "nope") {
		t.Fatal("secretExists")
	}
	if secretExists(nil)(context.Background(), id) {
		t.Fatal("nil vault")
	}
}

func TestFallbackUIAndReplace(t *testing.T) {
	a, _, d := build(t)
	ctx := context.Background()
	f := fallbackUI{d}
	if on, err := f.FallbackServeUI(ctx); err != nil || on {
		t.Fatal(on, err)
	}
	if err := f.SetFallbackServeUI(ctx, true); err != nil {
		t.Fatal(err)
	}
	if on, _ := f.FallbackServeUI(ctx); !on {
		t.Fatal("not stored")
	}
	vp := vaultPutter{a.Services.Vault}
	id1, err := vp.ReplaceSecret(ctx, "wifiap-profile:field-ap", "wifi_psk", []byte("first-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	id2, err := vp.ReplaceSecret(ctx, "wifiap-profile:field-ap", "wifi_psk", []byte("second-pass-456"))
	if err != nil || id2 != id1 {
		t.Fatal(id1, id2, err)
	}
}

func TestStackHealth(t *testing.T) {
	d := openDB(t)
	fb := &fakeBroker{FakeBroker: apitest.NewFakeBroker()}
	if err := stackHealth(fb, d)(context.Background()); err != nil {
		t.Fatal(err)
	}
	fb.healthErr = contracts.Errf(contracts.ErrUnavailable, "down")
	if err := stackHealth(fb, d)(context.Background()); err == nil {
		t.Fatal("broker down must fail the gate")
	}
}

func TestWaitApprovalForBrokerID(t *testing.T) {
	a, _, _ := build(t)
	st := a.Services.Risk.Approvals()
	old := mirrorPoll
	mirrorPoll = 5 * time.Millisecond
	defer func() { mirrorPoll = old }()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res := make(chan contracts.ApprovalState, 1)
	g := brokerAwareGate{inner: nil, st: st}
	go func() {
		s, _ := g.WaitApproval(ctx, "b-9") // broker id; mirror not created yet
		res <- s
	}()
	time.Sleep(20 * time.Millisecond)
	m, err := st.Create(ctx, contracts.Approval{Source: contracts.SourceMacro, Action: "send", RuleID: "r",
		Context: map[string]any{ctxBrokerApproval: "b-9"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Approve(ctx, m.ID, "anonymous@WEB"); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-res:
		if s != contracts.ApprovalApproved {
			t.Fatal(s)
		}
	case <-ctx.Done():
		t.Fatal("waiter never saw the mirrored decision")
	}
	// already decided mirror returns at once; app ids wait directly
	if s, err := waitApproval(ctx, st, "b-9"); err != nil || s != contracts.ApprovalApproved {
		t.Fatal(s, err)
	}
	if s, err := (approvalWaiter{st}).WaitApproval(ctx, m.ID); err != nil || s != contracts.ApprovalApproved {
		t.Fatal(s, err)
	}
	short, c2 := context.WithTimeout(ctx, 30*time.Millisecond)
	defer c2()
	if _, err := waitApproval(short, st, "never"); err == nil {
		t.Fatal("unknown id must end with ctx")
	}
}

type flakyReload struct {
	*fakeBroker
	fails int
}

func (f *flakyReload) ReloadPolicy(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reloads++
	if f.reloads <= f.fails {
		return contracts.Errf(contracts.ErrUnavailable, "broker starting")
	}
	return nil
}

func TestReloadWhenReachable(t *testing.T) {
	old := reloadBackoff
	reloadBackoff = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { reloadBackoff = old }()
	f := &flakyReload{fakeBroker: &fakeBroker{FakeBroker: apitest.NewFakeBroker()}, fails: 2}
	reloadWhenReachable(context.Background(), f, quiet())
	if f.reloads != 3 {
		t.Fatal(f.reloads)
	}
	f2 := &flakyReload{fakeBroker: &fakeBroker{FakeBroker: apitest.NewFakeBroker()}, fails: 99}
	reloadWhenReachable(context.Background(), f2, quiet())
	if f2.reloads != 3 {
		t.Fatal("gave up after the backoff list", f2.reloads)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reloadBackoff = []time.Duration{time.Hour}
	reloadWhenReachable(ctx, &flakyReload{fakeBroker: &fakeBroker{FakeBroker: apitest.NewFakeBroker()}, fails: 99}, quiet())
}
