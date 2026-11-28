package riskapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/configmgmt"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestAdapters(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, _, err := e.s.CreateRule(ctx, RiskRule{RiskRule: contracts.RiskRule{Name: "erase", Pattern: "^erase", Action: contracts.RiskBlock, Enabled: true}}); err != nil {
		t.Fatal(err)
	}
	wr := NewWorkflowRisk(e.s)
	ms := wr.Evaluate("show run\nerase all\rreload", "cisco", "d1")
	if len(ms) != 2 {
		t.Fatalf("workflow matches %+v", ms)
	}
	if len(wr.Evaluate("show run", "", "")) != 0 {
		t.Fatal("unexpected match")
	}
	cr := NewConfigRisk(e.s)
	for _, tc := range []struct {
		in   configmgmt.RiskInput
		want contracts.RiskAction
	}{
		{configmgmt.RiskInput{Command: "show\nerase x", Source: contracts.SourceREST}, contracts.RiskBlock},
		{configmgmt.RiskInput{Command: "reload", Vendor: "cisco"}, contracts.RiskApproval},
		{configmgmt.RiskInput{Command: "reload", SessionID: "s-cisco"}, contracts.RiskApproval},
		{configmgmt.RiskInput{Command: "show ver", DeviceID: "d1"}, contracts.RiskAllow},
	} {
		d, err := cr.Evaluate(ctx, tc.in)
		if err != nil || d.Action != tc.want {
			t.Fatalf("%+v → %+v %v", tc.in, d, err)
		}
	}
	if _, err := cr.Evaluate(ctx, configmgmt.RiskInput{SessionID: "bad"}); err == nil {
		t.Fatal("resolver error not returned")
	}
	ca := NewConfigApprovals(e.s)
	a, err := ca.Request(ctx, contracts.Approval{Source: contracts.SourceREST, Action: "config.apply", RuleID: "r"})
	if err != nil {
		t.Fatal(err)
	}
	if g, err := ca.Get(ctx, a.ID); err != nil || g.ID != a.ID {
		t.Fatal("get")
	}
	red := NewConfigRedactor(e.s)
	if strings.Contains(red.Redact("cisco", "username admin password 0 hunter2"), "hunter2") {
		t.Fatal("not redacted")
	}
	gate := NewWorkflowApprovals(e.s)
	id, err := gate.RequestApproval(ctx, workflow.ApprovalRequest{RunID: "run1", StepID: "s", WorkflowID: "wf", Message: "ok?", DeviceID: "d1", Context: map[string]any{"x": 1, "run_id": "spoof"}, ExpiresIn: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	got, _ := e.s.Approvals().Get(ctx, id)
	if got.Context["run_id"] != "run1" || got.Source != contracts.SourceWorkflow || got.RuleID != RuleWorkflowApproval {
		t.Fatalf("workflow approval %+v", got)
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		_, _, _ = e.s.Decide(ctx, id, true, contracts.Principal{Name: "op", Source: contracts.SourceWeb}, "")
	}()
	st, err := gate.WaitApproval(ctx, id)
	if err != nil || st != contracts.ApprovalApproved {
		t.Fatalf("wait %s %v", st, err)
	}
	if _, err := gate.RequestApproval(ctx, workflow.ApprovalRequest{Action: "custom"}); err != nil {
		t.Fatal(err)
	}
}

func callTool(t *testing.T, p mcp.ToolProvider, name string, args any) (*mcp.Result, error) {
	t.Helper()
	for _, tool := range p.Tools() {
		if tool.Name == name {
			raw, _ := json.Marshal(args)
			return tool.Handler(context.Background(), mcp.Call{Principal: contracts.Principal{Source: contracts.SourceMCP}, Args: raw})
		}
	}
	t.Fatalf("tool %s missing", name)
	return nil, nil
}

func TestMCPTools(t *testing.T) {
	e := newEnv(t)
	p := e.s.MCPTools()
	names := map[string]bool{}
	for _, tool := range p.Tools() {
		names[tool.Name] = true
		if tool.Annotations == nil || tool.Annotations.ReadOnlyHint == nil || !*tool.Annotations.ReadOnlyHint {
			t.Fatalf("%s not read-only", tool.Name)
		}
		if !json.Valid(tool.InputSchema) {
			t.Fatalf("%s schema", tool.Name)
		}
	}
	if len(names) != 2 || !names["list_approvals"] || !names["get_approval"] {
		t.Fatalf("tools %v (no approve/deny allowed)", names)
	}
	a, _ := e.s.Approvals().Create(context.Background(), contracts.Approval{Source: contracts.SourceMCP, DeviceID: "d1", RuleID: "r", Action: "send"})
	res, err := callTool(t, p, "list_approvals", map[string]any{"state": "pending", "device_id": "d1"})
	if err != nil || res.IsError {
		t.Fatal(err)
	}
	sc := res.StructuredContent.(map[string]any)["approvals"].([]contracts.Approval)
	if len(sc) != 1 || sc[0].ID != a.ID {
		t.Fatalf("list %+v", sc)
	}
	if _, err := callTool(t, p, "list_approvals", map[string]any{"bogus": 1}); err == nil {
		t.Fatal("unknown arg accepted")
	}
	res, err = callTool(t, p, "get_approval", map[string]any{"approval_id": a.ID})
	if err != nil || res.IsError || res.StructuredContent.(contracts.Approval).ID != a.ID {
		t.Fatalf("get %+v %v", res, err)
	}
	if res, _ := callTool(t, p, "get_approval", map[string]any{"approval_id": "nope"}); !res.IsError {
		t.Fatal("missing not error")
	}
	if _, err := callTool(t, p, "get_approval", map[string]any{}); !mcp.IsInvalidParams(err) {
		t.Fatal("empty id")
	}
	if _, err := callTool(t, p, "get_approval", map[string]any{"x": 1}); err == nil {
		t.Fatal("bad args")
	}
	// The service itself refuses MCP decisions even if a caller tried.
	if _, _, err := e.s.Decide(context.Background(), a.ID, true, contracts.Principal{Source: contracts.SourceMCP}, ""); code(err) != contracts.ErrForbidden {
		t.Fatal("MCP decide allowed")
	}
}

func TestMemStoreBackedService(t *testing.T) {
	ctx := context.Background()
	ms := risk.NewMemStore(risk.MemConfig{})
	s, err := New(ctx, Deps{DB: openDB(t), Approvals: ms})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, ok := s.Approvals().(*publishingStore); !ok {
		t.Fatal("not wrapped")
	}
	sub := s.hub.subscribe()
	a, _ := s.Approvals().Create(ctx, contracts.Approval{RuleID: "r"})
	if got := <-sub.ch; got.ID != a.ID {
		t.Fatal("create not published")
	}
	ap, warn, err := s.Decide(ctx, a.ID, false, contracts.Principal{Name: "u", Source: contracts.SourceREST}, "c")
	if err != nil || warn != "" || ap.State != contracts.ApprovalDenied || ap.DecidedBy != "u@REST" {
		t.Fatalf("%+v %v", ap, err)
	}
	b, _ := s.Approvals().Create(ctx, contracts.Approval{RuleID: "r"})
	if _, _, err := s.Decide(ctx, b.ID, true, contracts.Principal{Source: contracts.SourceWeb}, ""); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.PendingCount(ctx); n != 0 {
		t.Fatal("pending")
	}
	rctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	s.Run(rctx)
	if _, err := New(ctx, Deps{}); err == nil {
		t.Fatal("nil DB accepted")
	}
	if s.Engine() == nil {
		t.Fatal("engine")
	}
}

func TestPublishingStoreDecide(t *testing.T) {
	ctx := context.Background()
	ms := risk.NewMemStore(risk.MemConfig{})
	p := &publishingStore{Store: ms, pub: func(contracts.Approval) {}}
	a, _ := p.Create(ctx, contracts.Approval{RuleID: "r"})
	if d, err := p.Decide(ctx, a.ID, contracts.ApprovalApproved, "u", "c"); err != nil || d.State != contracts.ApprovalApproved {
		t.Fatalf("%+v %v", d, err)
	}
	b, _ := p.Create(ctx, contracts.Approval{RuleID: "r"})
	if d, err := p.Decide(ctx, b.ID, contracts.ApprovalDenied, "u", "c"); err != nil || d.State != contracts.ApprovalDenied {
		t.Fatalf("%+v %v", d, err)
	}
	// A commenting store gets the comment.
	e := newEnv(t)
	dp := &publishingStore{Store: e.s.store, pub: func(contracts.Approval) {}}
	c, _ := dp.Create(ctx, contracts.Approval{RuleID: "r", ExpiresAt: time.Now().Add(time.Minute)})
	if d, err := dp.Decide(ctx, c.ID, contracts.ApprovalDenied, "u", "cancelled by user"); err != nil || d.Context[ctxComment] != "cancelled by user" {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestServiceRunDBStore(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	e.s.Run(ctx)
}

func TestRebuildSkipsInvalidRows(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	// Rows written by someone else that do not compile are skipped, not fatal.
	_, _ = e.s.rules.Create(ctx, "bad", map[string]any{"name": "bad", "pattern": "(", "action": "block", "enabled": true}, true)
	_, _ = e.s.rules.Create(ctx, "bad2", `not json`, true)
	_, _ = e.s.rules.Create(ctx, "bad3", map[string]any{"name": "w", "pattern": "x", "action": "block", "maintenance_window": "gone"}, true)
	_, _ = e.s.wins.Create(ctx, "badw", map[string]any{"tz": "Mars/Base"}, true)
	_, _ = e.s.redac.Create(ctx, "badr", map[string]any{"pattern": "("}, true)
	if err := e.s.Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	if len(e.s.Windows()) != 0 || len(e.s.RedactionRules()) != 0 {
		t.Fatal("invalid rows kept")
	}
	if d := e.s.Engine().Evaluate(risk.Input{Text: "x"}); d.Verdict != risk.Allow {
		t.Fatalf("invalid rule compiled: %+v", d)
	}
}
