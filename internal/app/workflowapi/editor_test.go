package workflowapi

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/macro/macrotest"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// These tests pin the shapes used by web/src/features/workflow-editor/api.ts.

func TestEditorWorkflowEndpoints(t *testing.T) {
	e := newEnv(t)
	e.h.d.SecretExists = func(_ context.Context, id string) bool { return id == "vault:lab" }
	e.createWorkflow(simpleWorkflow("wf-a"))
	e.createWorkflow(slowWorkflow("validate")) // POST-only literal: not reserved

	// Lists carry full definitions.
	var list struct {
		Items []map[string]any `json:"items"`
	}
	e.do("GET", "/api/v1/workflows", nil).json(t, &list)
	if len(list.Items) != 2 || list.Items[0]["steps"] == nil || list.Items[0]["step_count"] != float64(1) {
		t.Fatalf("list %+v", list.Items)
	}
	e.expect(e.do("GET", "/api/v1/workflows/validate", nil), http.StatusOK)
	e.expect(e.do("PUT", "/api/v1/workflows/wf-a", list.Items[1]), http.StatusOK) // list item round-trips

	var cat struct{ Items []workflow.NodeSpec }
	e.do("GET", "/api/v1/workflows/catalog", nil).json(t, &cat)
	if len(cat.Items) < 10 {
		t.Fatal("catalog")
	}

	var v ValidationResult
	e.do("POST", "/api/v1/workflows/validate", map[string]any{"id": "x", "name": "x", "steps": []any{}}).json(t, &v)
	if v.Valid || len(v.Problems) == 0 || len(v.Errors) != len(v.Problems) {
		t.Fatalf("validate %+v", v)
	}

	// Dry run of an unsaved definition returns a bare Impact.
	var imp workflow.Impact
	r := e.do("POST", "/api/v1/workflows/dry-run", map[string]any{"definition": simpleWorkflow("draft"), "inputs": map[string]any{"host": "192.0.2.1", "pw": "anything"}})
	e.expect(r, http.StatusOK)
	r.json(t, &imp)
	if imp.WorkflowID != "draft" || len(imp.Steps) != 1 {
		t.Fatalf("impact %s", r.Body.String())
	}
	e.expect(e.do("POST", "/api/v1/workflows/dry-run", map[string]any{"inputs": map[string]any{}}), http.StatusBadRequest)
	e.expect(e.do("POST", "/api/v1/workflows/dry-run", map[string]any{"definition": map[string]any{"id": "x", "name": "x", "steps": []any{}}}), http.StatusBadRequest)
	e.expect(e.do("POST", "/api/v1/workflows/dry-run", map[string]any{"definition": simpleWorkflow("d"), "inputs": map[string]any{"pw": map[string]any{"y": 1}}}), http.StatusBadRequest)
	e.expect(e.do("POST", "/api/v1/workflows/dry-run", nil), http.StatusBadRequest)

	// POST /workflows/{id}/runs returns the Run; bare known secret ids are accepted.
	e.expect(e.do("POST", "/api/v1/workflows/wf-a/runs", map[string]any{"inputs": map[string]any{"host": "192.0.2.1", "pw": "hunter2"}}), http.StatusBadRequest)
	r = e.do("POST", "/api/v1/workflows/wf-a/runs", map[string]any{"inputs": map[string]any{"host": "192.0.2.1", "pw": "vault:lab"}})
	e.expect(r, http.StatusAccepted)
	m := r.m(t)
	if m["id"] == nil || m["id"] != m["run_id"] || m["status"] != "queued" || m["steps"] == nil {
		t.Fatalf("run body %v", m)
	}
	run := e.waitRun(m["id"].(string))
	if run.Inputs["pw"] != "vault:lab" {
		t.Fatalf("secret ref %v", run.Inputs)
	}

	// Runs list items carry status; cancel returns the Run.
	r = e.do("POST", "/api/v1/workflows/validate/runs", nil)
	slow := r.m(t)["id"].(string)
	e.waitStep(slow, "w", workflow.StepRunning)
	var runs struct {
		Items []map[string]any `json:"items"`
	}
	e.do("GET", "/api/v1/runs?workflow_id=wf-a&limit=50", nil).json(t, &runs)
	if len(runs.Items) != 1 || runs.Items[0]["status"] != "succeeded" || runs.Items[0]["created_at"] == nil {
		t.Fatalf("runs %+v", runs)
	}
	r = e.do("POST", "/api/v1/runs/"+slow+"/cancel", map[string]any{})
	e.expect(r, http.StatusAccepted)
	if m := r.m(t); m["id"] != slow || m["status"] == nil {
		t.Fatalf("cancel body %v", m)
	}
	e.waitRun(slow)
}

func TestEditorSchedulesAndSecrets(t *testing.T) {
	e := newEnv(t)
	e.h.d.SecretExists = func(_ context.Context, id string) bool { return id == "vault:lab" }
	e.createWorkflow(simpleWorkflow("wf-a"))
	r := e.do("POST", "/api/v1/schedules", map[string]any{"name": "n", "workflow_id": "wf-a", "kind": "interval", "every": "1h", "enabled": true,
		"inputs": map[string]any{"host": "192.0.2.1", "pw": "vault:lab"}})
	e.expect(r, http.StatusCreated)
	sc := r.m(t)
	pw, _ := sc["inputs"].(map[string]any)["pw"].(map[string]any)
	if pw["secret_id"] != "vault:lab" {
		t.Fatalf("secret not canonicalized: %v", sc["inputs"])
	}
	id, err := NewScheduleTrigger(e.engine, e.stores.Workflows).TriggerWorkflow(context.Background(),
		scheduleTriggerReq{ScheduleID: sc["id"].(string), WorkflowID: "wf-a", Inputs: sc["inputs"].(map[string]any)})
	if err != nil {
		t.Fatal(err)
	}
	if run := e.waitRun(id); run.Status != workflow.RunSucceeded {
		t.Fatalf("triggered %s", run.Status)
	}

	var up Upcoming
	e.do("POST", "/api/v1/schedules/preview", map[string]any{"schedule": map[string]any{"kind": "interval", "every": "10m", "enabled": true}, "n": 3}).json(t, &up)
	if len(up.Times) != 3 || len(up.Items) != 3 {
		t.Fatalf("preview %+v", up)
	}
}

func TestEditorMacroTargets(t *testing.T) {
	e := newEnv(t)
	e.expect(e.do("POST", "/api/v1/macros", simpleMacro("mc-a")), http.StatusCreated)
	e.broker.On("sess-d1", macrotest.Rule{Match: "status", Reply: []string{"ok\r\nFGT # "}})
	e.broker.On("sess-d2", macrotest.Rule{Match: "status", Reply: []string{"ok\r\nFGT # "}})

	// Not configured.
	e.expect(e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"device": "d1"}), http.StatusServiceUnavailable)
	e.expect(e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"device_group": "g1"}), http.StatusServiceUnavailable)

	opened := 0
	e.h.d.DeviceSession = func(_ context.Context, dev string) (string, error) {
		if dev == "bad" {
			return "", contracts.Errf(contracts.ErrNotFound, "device bad not found")
		}
		opened++
		return "sess-" + dev, nil
	}
	e.h.d.GroupMembers = func(_ context.Context, g string) ([]string, error) {
		switch g {
		case "g1":
			return []string{"d1", "d2", "d1"}, nil
		case "empty":
			return nil, nil
		}
		return nil, errors.New("boom")
	}

	// Dry run does not open sessions.
	r := e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"device_group": "g1", "dry_run": true})
	e.expect(r, http.StatusOK)
	if opened != 0 {
		t.Fatal("dry run opened sessions")
	}
	var single struct {
		macro.Result
		Target macro.Target `json:"target"`
	}
	r = e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"device": "d1", "vars": map[string]any{"cmd": "get system status"}})
	e.expect(r, http.StatusOK)
	r.json(t, &single)
	if single.Status != macro.StatusSucceeded || single.Target.DeviceID != "d1" || single.SessionID != "sess-d1" {
		t.Fatalf("device run %s", r.Body.String())
	}
	var group macroGroupResult
	r = e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"device_group": "g1"})
	e.expect(r, http.StatusOK)
	r.json(t, &group)
	if group.Status != MacroRunSucceeded || len(group.Results) != 2 || group.Results[1].Target.DeviceID != "d2" {
		t.Fatalf("group run %s", r.Body.String())
	}
	e.expect(e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"device": "bad"}), http.StatusNotFound)
	e.expect(e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"device_group": "empty"}), http.StatusBadRequest)
	e.expect(e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"device_group": "zzz"}), http.StatusInternalServerError)
	e.expect(e.do("POST", "/api/v1/macros/mc-a/run", map[string]any{"device": "d1", "session_id": "s1"}), http.StatusBadRequest)

	// MCP accepts device_id / group_id.
	m := e.mustCall("run_macro", map[string]any{"macro_id": "mc-a", "device_id": "d2", "wait_ms": 10000})
	if m["state"] != MacroRunSucceeded {
		t.Fatalf("mcp device %v", m)
	}
	if _, err := e.call("run_macro", map[string]any{"macro_id": "mc-a", "group_id": "empty"}); !hasCode(err, contracts.ErrInvalid) {
		t.Fatalf("mcp empty group: %v", err)
	}

	// Failure before the run starts yields a synthesized failed result.
	res := resultOf(MacroRun{MacroID: "m"}, MacroTargetResult{Target: macro.Target{SessionID: "s"}, Error: "x"})
	if res.Status != macro.StatusFailed || res.FailedStep != -1 || res.Transcript == nil {
		t.Fatalf("synth %+v", res)
	}
}
