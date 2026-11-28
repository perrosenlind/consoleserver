package workflowapi

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/macro/macrotest"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var mcpPrincipal = contracts.Principal{Name: "agent", Source: contracts.SourceMCP, ClientID: "m-1"}

func (e *env) tool(name string) mcp.Tool {
	e.t.Helper()
	for _, tl := range e.h.MCPTools().Tools() {
		if tl.Name == name {
			return tl
		}
	}
	e.t.Fatalf("no tool %s", name)
	return mcp.Tool{}
}

// call invokes a tool and returns the structured content as a map.
func (e *env) call(name string, args any) (map[string]any, error) {
	e.t.Helper()
	b, _ := json.Marshal(args)
	res, err := e.tool(name).Handler(context.Background(), mcp.Call{Principal: mcpPrincipal, Args: b})
	if err != nil {
		return nil, err
	}
	if res.IsError {
		e.t.Fatalf("%s: unexpected error result %+v", name, res)
	}
	var m map[string]any
	sb, _ := json.Marshal(res.StructuredContent)
	_ = json.Unmarshal(sb, &m)
	if len(res.Content) == 0 || res.Content[0].Text == "" {
		e.t.Fatalf("%s: no text content", name)
	}
	return m, nil
}

func (e *env) mustCall(name string, args any) map[string]any {
	e.t.Helper()
	m, err := e.call(name, args)
	if err != nil {
		e.t.Fatalf("%s: %v", name, err)
	}
	return m
}

func TestMCPToolSetAndPolicy(t *testing.T) {
	e := newEnv(t)
	tools := e.h.MCPTools().Tools()
	var names []string
	for _, tl := range tools {
		names = append(names, tl.Name)
		if tl.Annotations == nil || !json.Valid(tl.InputSchema) || tl.Handler == nil {
			t.Errorf("%s: incomplete", tl.Name)
		}
		for _, bad := range []string{"create", "update", "delete", "approve", "deny", "edit", "enable", "disable"} {
			if strings.Contains(tl.Name, bad) {
				t.Errorf("ADR-024: forbidden tool %s", tl.Name)
			}
		}
		ro := tl.Annotations.ReadOnlyHint != nil && *tl.Annotations.ReadOnlyHint
		if strings.HasPrefix(tl.Name, "list_") || strings.HasPrefix(tl.Name, "get_") {
			if !ro {
				t.Errorf("%s should be read-only", tl.Name)
			}
		}
		if strings.HasPrefix(tl.Name, "run_") && (tl.Annotations.DestructiveHint == nil || !*tl.Annotations.DestructiveHint) {
			t.Errorf("%s should be destructive", tl.Name)
		}
	}
	if !slices.Equal(names, MCPToolNames) {
		t.Fatalf("tools %v", names)
	}
	srv := mcp.NewServer(mcp.Options{Logger: quiet})
	if err := srv.Register(e.h.MCPTools()); err != nil {
		t.Fatalf("register: %v", err)
	}
}

func TestMCPWorkflowTools(t *testing.T) {
	e := newEnv(t)
	e.createWorkflow(simpleWorkflow("wf-a"))
	e.createWorkflow(slowWorkflow("wf-slow"))

	m := e.mustCall("list_workflows", map[string]any{"q": "simple"})
	if items := m["items"].([]any); len(items) != 1 {
		t.Fatalf("list %v", m)
	}
	m = e.mustCall("list_workflows", nil)
	if items := m["items"].([]any); len(items) != 2 {
		t.Fatalf("list all %v", m)
	}
	m = e.mustCall("get_workflow", map[string]any{"name": "Simple wf-a"})
	if m["workflow"].(map[string]any)["id"] != "wf-a" || len(m["steps"].([]any)) != 1 {
		t.Fatalf("get %v", m)
	}
	for _, args := range []map[string]any{{}, {"workflow_id": "a", "name": "b"}, {"bogus": 1}} {
		if _, err := e.call("get_workflow", args); !mcp.IsInvalidParams(err) {
			t.Errorf("%v: %v", args, err)
		}
	}
	if _, err := e.call("get_workflow", map[string]any{"workflow_id": "nope"}); !hasCode(err, contracts.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}

	// Dry run.
	m = e.mustCall("run_workflow", map[string]any{"workflow_id": "wf-a", "inputs": map[string]any{"host": "192.0.2.1"}, "dry_run": true})
	if m["dry_run"] != true || m["impact"] == nil {
		t.Fatalf("dry %v", m)
	}
	// Literal secrets rejected.
	if _, err := e.call("run_workflow", map[string]any{"workflow_id": "wf-a", "inputs": map[string]any{"host": "h", "pw": "x"}}); !hasCode(err, contracts.ErrInvalid) {
		t.Fatalf("literal: %v", err)
	}
	if _, err := e.call("run_workflow", map[string]any{"workflow_id": "wf-a", "inputs": map[string]any{"pw": map[string]any{"x": 1}}, "dry_run": true}); !hasCode(err, contracts.ErrInvalid) {
		t.Fatalf("dry literal: %v", err)
	}
	if _, err := e.call("run_workflow", map[string]any{"workflow_id": "nope"}); !hasCode(err, contracts.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := e.call("run_workflow", map[string]any{}); !mcp.IsInvalidParams(err) {
		t.Fatalf("no id: %v", err)
	}
	if _, err := e.call("run_workflow", map[string]any{"wait_ms": "x"}); !mcp.IsInvalidParams(err) {
		t.Fatalf("bad type: %v", err)
	}
	// Run and wait: attributed to MCP.
	m = e.mustCall("run_workflow", map[string]any{"workflow_id": "wf-a", "inputs": map[string]any{"host": "192.0.2.1", "pw": map[string]any{"secret_id": "vault:lab"}}, "wait_ms": 10000})
	if m["state"] != "succeeded" || m["outputs"].(map[string]any)["greeting"] != "hi" {
		t.Fatalf("run %v", m)
	}
	run, _ := e.engine.Get(context.Background(), m["run_id"].(string))
	if run.Trigger.Type != "mcp" || run.Trigger.Principal.Source != contracts.SourceMCP || run.Trigger.Principal.Name != "agent" {
		t.Fatalf("attribution %+v", run.Trigger)
	}
	// Slow run: wait times out and returns current state.
	m = e.mustCall("run_workflow", map[string]any{"workflow_id": "wf-slow", "wait_ms": 30})
	slowID := m["run_id"].(string)
	if s := m["state"]; s != "running" && s != "queued" {
		t.Fatalf("slow %v", m)
	}
	e.waitStep(slowID, "w", workflow.StepRunning)

	m = e.mustCall("get_run", map[string]any{"run_id": slowID})
	if m["kind"] != "workflow" || len(m["steps"].([]any)) != 1 {
		t.Fatalf("get_run %v", m)
	}
	m = e.mustCall("get_run", map[string]any{"run_id": slowID, "include_steps": false})
	if _, ok := m["steps"]; ok {
		t.Fatal("steps included")
	}
	if _, err := e.call("get_run", map[string]any{"run_id": "nope"}); !hasCode(err, contracts.ErrNotFound) {
		t.Fatalf("missing run: %v", err)
	}
	if _, err := e.call("get_run", map[string]any{}); !mcp.IsInvalidParams(err) {
		t.Fatalf("no run id: %v", err)
	}
	if _, err := e.call("get_run", map[string]any{"x": 1}); !mcp.IsInvalidParams(err) {
		t.Fatalf("bad args: %v", err)
	}
	e.mustCall("cancel_run", map[string]any{"run_id": slowID})
	if r := e.waitRun(slowID); r.Status != workflow.RunCancelled {
		t.Fatalf("cancel %s", r.Status)
	}
	if _, err := e.call("cancel_run", map[string]any{"run_id": slowID}); !hasCode(err, contracts.ErrConflict) {
		t.Fatalf("cancel twice: %v", err)
	}
	if _, err := e.call("cancel_run", map[string]any{"run_id": "nope"}); !hasCode(err, contracts.ErrNotFound) {
		t.Fatalf("cancel missing: %v", err)
	}
	if _, err := e.call("cancel_run", map[string]any{}); !mcp.IsInvalidParams(err) {
		t.Fatalf("cancel no id: %v", err)
	}
	if _, err := e.call("cancel_run", map[string]any{"z": 1}); !mcp.IsInvalidParams(err) {
		t.Fatalf("cancel bad args: %v", err)
	}

	// Schedules (read-only).
	e.expect(e.do("POST", "/api/v1/schedules", map[string]any{"name": "s", "workflow_id": "wf-slow", "kind": "interval", "every": "1h"}), http.StatusCreated)
	m = e.mustCall("list_schedules", map[string]any{"workflow_id": "wf-slow", "enabled": true})
	if len(m["items"].([]any)) != 1 {
		t.Fatalf("schedules %v", m)
	}
	if _, err := e.call("list_schedules", map[string]any{"x": 1}); !mcp.IsInvalidParams(err) {
		t.Fatal("bad args")
	}
	if _, err := e.call("list_workflows", map[string]any{"x": 1}); !mcp.IsInvalidParams(err) {
		t.Fatal("bad args")
	}
}

func TestMCPMacroTools(t *testing.T) {
	e := newEnv(t)
	e.expect(e.do("POST", "/api/v1/macros", simpleMacro("mc-a")), http.StatusCreated)
	e.broker.On("s1", macrotest.Rule{Match: "status", Reply: []string{"Version: v7\r\nFGT # "}})

	m := e.mustCall("list_macros", map[string]any{"vendor": "fortinet"})
	if len(m["items"].([]any)) != 1 {
		t.Fatalf("list %v", m)
	}
	if _, err := e.call("list_macros", map[string]any{"x": 1}); !mcp.IsInvalidParams(err) {
		t.Fatal("bad args")
	}
	m = e.mustCall("run_macro", map[string]any{"name": "Show mc-a", "session_id": "s1", "dry_run": true, "vars": map[string]any{"cmd": "execute reboot"}})
	imp := m["impact"].(map[string]any)
	if m["dry_run"] != true || imp["destructive"] != true || imp["blocked"] != false {
		t.Fatalf("dry %v", m)
	}
	m = e.mustCall("run_macro", map[string]any{"macro_id": "mc-a", "session_id": "s1", "wait_ms": 10000})
	if m["state"] != MacroRunSucceeded {
		t.Fatalf("run %v", m)
	}
	sent := e.broker.Sent()
	if len(sent) != 1 || sent[0].Principal.Source != contracts.SourceMCP || sent[0].Principal.Name != "agent" {
		t.Fatalf("sent as %+v", sent)
	}
	runID := m["run_id"].(string)
	m = e.mustCall("get_run", map[string]any{"run_id": runID})
	if m["kind"] != "macro" {
		t.Fatalf("get macro run %v", m)
	}
	if _, err := e.call("get_run", map[string]any{"run_id": "mr-nope"}); !hasCode(err, contracts.ErrNotFound) {
		t.Fatalf("missing macro run: %v", err)
	}
	if _, err := e.call("cancel_run", map[string]any{"run_id": runID}); !hasCode(err, contracts.ErrConflict) {
		t.Fatalf("cancel finished macro run: %v", err)
	}
	// No-wait run returns immediately.
	m = e.mustCall("run_macro", map[string]any{"macro_id": "mc-a", "session_ids": []string{"s1"}})
	if m["state"] != MacroRunRunning {
		t.Fatalf("async %v", m)
	}
	waitMacro(t, e.h, m["run_id"].(string))

	for _, args := range []map[string]any{{"session_id": "s1"}, {"macro_id": "mc-a"}, {"macro_id": "mc-a", "name": "x", "session_id": "s1"}, {"nope": 1}} {
		if _, err := e.call("run_macro", args); !mcp.IsInvalidParams(err) {
			t.Errorf("%v: %v", args, err)
		}
	}
	if _, err := e.call("run_macro", map[string]any{"macro_id": "nope", "session_id": "s1"}); !hasCode(err, contracts.ErrNotFound) {
		t.Fatalf("missing macro: %v", err)
	}
	e.expect(e.do("PATCH", "/api/v1/macros/mc-a", map[string]any{"enabled": false}), http.StatusOK)
	if _, err := e.call("run_macro", map[string]any{"macro_id": "mc-a", "session_id": "s1"}); !hasCode(err, contracts.ErrConflict) {
		t.Fatalf("disabled: %v", err)
	}
}

func TestMCPAuthzDenied(t *testing.T) {
	e := newEnv(t)
	e.authz.denyAll = true
	args := map[string]map[string]any{
		"list_macros": {}, "run_macro": {"macro_id": "m", "session_id": "s"}, "list_workflows": {},
		"get_workflow": {"workflow_id": "w"}, "run_workflow": {"workflow_id": "w"}, "get_run": {"run_id": "r"},
		"cancel_run": {"run_id": "r"}, "list_schedules": {},
	}
	for _, name := range MCPToolNames {
		if _, err := e.call(name, args[name]); !hasCode(err, contracts.ErrForbidden) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !e.authz.has("workflow.run") || !e.authz.has("macro.run") {
		t.Fatal("actions not checked")
	}
}

func TestMCPBounding(t *testing.T) {
	big := strings.Repeat("x", maxStepOutputBytes+1)
	r := &workflow.Run{ID: "r", Definition: &workflow.Definition{Steps: []workflow.Step{{ID: "a"}, {ID: "b", DependsOn: []string{"a"}}}},
		Steps: map[string]*workflow.StepState{
			"a": {Status: workflow.StepSucceeded, Outputs: map[string]any{"out": big}},
			"b": {Status: workflow.StepRunning, ApprovalID: "ap-1", Outputs: map[string]any{"small": 1}},
		}}
	steps := boundedSteps(r)
	if len(steps) != 2 || steps[0].ID != "a" || steps[0].Outputs["truncated"] != true || steps[1].Outputs["small"] != 1 {
		t.Fatalf("bounded %+v", steps)
	}
	if r.Steps["a"].Outputs["out"] != big {
		t.Fatal("original mutated")
	}
	if w := waitingReason(r); w == nil || w["approval_id"] != "ap-1" {
		t.Fatalf("waiting %v", w)
	}
	r.Definition = nil
	if len(boundedSteps(r)) != 2 {
		t.Fatal("without definition")
	}
	if waitingReason(&workflow.Run{}) != nil {
		t.Fatal("no waiting")
	}
	if boundedVars(nil) == nil {
		t.Fatal("nil vars")
	}
	if v := boundedVars(map[string]any{"x": strings.Repeat("y", maxStepOutputBytes*5)}).(map[string]any); v["truncated"] != true {
		t.Fatal("vars not truncated")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("bad schema accepted")
		}
	}()
	schemaJSON("{")
}
