package wiring

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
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
