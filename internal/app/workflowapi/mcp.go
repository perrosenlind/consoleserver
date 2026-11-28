package workflowapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// maxStepOutputBytes bounds each step's serialized outputs in get_run.
const maxStepOutputBytes = 4 << 10

// MCPToolNames lists the automation tools in registration order. Per
// ADR-024 none of them creates, edits or deletes workflows, macros or
// schedules, and none decides approvals.
var MCPToolNames = []string{"list_macros", "run_macro", "list_workflows", "get_workflow", "run_workflow", "get_run", "cancel_run", "list_schedules"}

// MCPTools returns the automation tool group (docs/07 §4.4).
func (h *Handler) MCPTools() mcp.ToolProvider { return mcp.ToolsFunc(h.mcpTools) }

func schemaJSON(s string) json.RawMessage {
	if !json.Valid([]byte(s)) {
		panic("workflowapi: invalid schema JSON: " + s)
	}
	return json.RawMessage(s)
}

func bp(b bool) *bool { return &b }

func (h *Handler) mcpTools() []mcp.Tool {
	ro := &mcp.ToolAnnotations{ReadOnlyHint: bp(true), OpenWorldHint: bp(false)}
	run := &mcp.ToolAnnotations{ReadOnlyHint: bp(false), DestructiveHint: bp(true), OpenWorldHint: bp(true)}
	const filter = `"vendor":{"type":"string","description":"Vendor profile id"},"q":{"type":"string","maxLength":256,"description":"Free-text filter on name/description"}`
	const waitProp = `"wait_ms":{"type":"integer","minimum":0,"maximum":60000,"default":0,"description":"Wait up to this long for the run to finish"}`
	return []mcp.Tool{
		{Name: "list_macros", Title: "List macros",
			Description: "List stored console macros (id, name, description, vendor, default vars).",
			InputSchema: schemaJSON(`{"type":"object","additionalProperties":false,"properties":{` + filter + `}}`),
			Annotations: ro, Handler: h.mcpListMacros},
		{Name: "run_macro", Title: "Run macro",
			Description: "Run a stored macro on one or more sessions (tagged source MCP; subject to TX mode, risk rules and approvals). " +
				"dry_run=true returns the commands it would send without sending anything.",
			InputSchema: schemaJSON(`{"type":"object","additionalProperties":false,"properties":{` +
				`"macro_id":{"type":"string"},"name":{"type":"string"},` +
				`"session_id":{"type":"string"},"session_ids":{"type":"array","maxItems":32,"items":{"type":"string"}},` +
				`"device_id":{"type":"string","description":"Run on this device's session"},"group_id":{"type":"string","description":"Run on every device of this group (max 32)"},` +
				`"vars":{"type":"object","additionalProperties":{"type":"string"}},"dry_run":{"type":"boolean","default":false},` + waitProp + `}}`),
			Annotations: run, Handler: h.mcpRunMacro},
		{Name: "list_workflows", Title: "List workflows",
			Description: "List workflows with their typed input schema.",
			InputSchema: schemaJSON(`{"type":"object","additionalProperties":false,"properties":{` + filter + `}}`),
			Annotations: ro, Handler: h.mcpListWorkflows},
		{Name: "get_workflow", Title: "Get workflow",
			Description: "Get a workflow summary: typed inputs and the step list.",
			InputSchema: schemaJSON(`{"type":"object","additionalProperties":false,"properties":{"workflow_id":{"type":"string"},"name":{"type":"string"}}}`),
			Annotations: ro, Handler: h.mcpGetWorkflow},
		{Name: "run_workflow", Title: "Run workflow",
			Description: "Start a workflow run (attributed to MCP). Secret-typed inputs accept only {\"secret_id\": \"...\"}. " +
				"dry_run=true returns the impact preview without side effects. wait_ms waits for completion; on timeout the current state is returned.",
			InputSchema: schemaJSON(`{"type":"object","additionalProperties":false,"properties":{` +
				`"workflow_id":{"type":"string"},"name":{"type":"string"},"inputs":{"type":"object"},` +
				`"dry_run":{"type":"boolean","default":false},` + waitProp + `}}`),
			Annotations: run, Handler: h.mcpRunWorkflow},
		{Name: "get_run", Title: "Get run",
			Description: "Get a workflow run (or a macro run, id prefix mr-) with step states and bounded outputs (secrets masked).",
			InputSchema: schemaJSON(`{"type":"object","additionalProperties":false,"required":["run_id"],"properties":{"run_id":{"type":"string","minLength":1},"include_steps":{"type":"boolean","default":true}}}`),
			Annotations: ro, Handler: h.mcpGetRun},
		{Name: "cancel_run", Title: "Cancel run",
			Description: "Request cancellation of a queued or running workflow or macro run.",
			InputSchema: schemaJSON(`{"type":"object","additionalProperties":false,"required":["run_id"],"properties":{"run_id":{"type":"string","minLength":1}}}`),
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: bp(false), DestructiveHint: bp(false), IdempotentHint: bp(true), OpenWorldHint: bp(false)},
			Handler:     h.mcpCancelRun},
		{Name: "list_schedules", Title: "List schedules",
			Description: "List workflow schedules with their next activation and last run.",
			InputSchema: schemaJSON(`{"type":"object","additionalProperties":false,"properties":{"workflow_id":{"type":"string"},"enabled":{"type":"boolean"}}}`),
			Annotations: ro, Handler: h.mcpListSchedules},
	}
}

func jsonResult(v any) *mcp.Result {
	b, _ := json.MarshalIndent(v, "", "  ")
	return mcp.TextResult(string(b), v)
}

func (h *Handler) allowMCP(call mcp.Call, action, resource string) error {
	return authz.Allow(h.d.Authz, call.Principal, action, resource)
}

// pickID returns id, or "name:<name>" when only a name is given.
func pickID(id, name, field string) (string, error) {
	switch {
	case id != "" && name != "":
		return "", mcp.InvalidParams("give either %s or name, not both", field)
	case id != "":
		return id, nil
	case name != "":
		return "name:" + name, nil
	}
	return "", mcp.InvalidParams("%s or name is required", field)
}

func (h *Handler) mcpListMacros(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct{ Vendor, Q string }
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if err := h.allowMCP(call, "macro.list", "macro"); err != nil {
		return nil, err
	}
	recs, err := h.d.Macros.List(ctx)
	if err != nil {
		return nil, err
	}
	return jsonResult(map[string]any{"items": filterMacros(recs, a.Vendor, a.Q)}), nil
}

func (h *Handler) mcpRunMacro(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		MacroID    string            `json:"macro_id"`
		Name       string            `json:"name"`
		SessionID  string            `json:"session_id"`
		SessionIDs []string          `json:"session_ids"`
		DeviceID   string            `json:"device_id"`
		GroupID    string            `json:"group_id"`
		Vars       map[string]string `json:"vars"`
		DryRun     bool              `json:"dry_run"`
		WaitMS     int               `json:"wait_ms"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	id, err := pickID(a.MacroID, a.Name, "macro_id")
	if err != nil {
		return nil, err
	}
	req := MacroRunRequest{SessionID: a.SessionID, SessionIDs: a.SessionIDs, Device: a.DeviceID, DeviceGroup: a.GroupID}
	if a.DeviceID == "" && a.GroupID == "" {
		if _, err := req.sessions(); err != nil {
			return nil, mcp.InvalidParams("%s", restxMessage(err))
		}
	}
	if err := h.allowMCP(call, "macro.run", "macro:"+id); err != nil {
		return nil, err
	}
	rec, err := h.d.Macros.Get(ctx, id)
	if err != nil {
		return nil, notFoundAs(err, "macro", id)
	}
	targets, err := h.resolveTargets(ctx, req, !a.DryRun)
	if err != nil {
		return nil, err
	}
	if a.DryRun {
		return jsonResult(map[string]any{"dry_run": true, "impact": h.macroImpact(rec.Macro, targetNames(targets), a.Vars)}), nil
	}
	p := call.Principal
	p.Source = contracts.SourceMCP
	run, err := h.startMacro(rec, targets, a.Vars, nil, p)
	if err != nil {
		return nil, err
	}
	if d := waitMS(a.WaitMS); d > 0 {
		wctx, cancel := context.WithTimeout(ctx, d)
		run, _ = h.macros.wait(wctx, run.ID)
		cancel()
	}
	return jsonResult(map[string]any{"run_id": run.ID, "state": run.State, "run": run}), nil
}

func restxMessage(err error) string {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Message
	}
	return err.Error()
}

func (h *Handler) mcpListWorkflows(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct{ Vendor, Q string }
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if err := h.allowMCP(call, "workflow.list", "workflow"); err != nil {
		return nil, err
	}
	recs, err := h.d.Workflows.List(ctx)
	if err != nil {
		return nil, err
	}
	q := strings.ToLower(a.Q)
	items := make([]WorkflowSummary, 0, len(recs))
	for _, r := range recs {
		if q != "" && !strings.Contains(strings.ToLower(r.Definition.Name+" "+r.Definition.Description), q) {
			continue
		}
		items = append(items, summaryOf(r))
	}
	return jsonResult(map[string]any{"items": items}), nil
}

type stepSummary struct {
	ID        string   `json:"id"`
	Name      string   `json:"name,omitempty"`
	Type      string   `json:"type"`
	DependsOn []string `json:"depends_on,omitempty"`
}

func (h *Handler) mcpGetWorkflow(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		WorkflowID string `json:"workflow_id"`
		Name       string `json:"name"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	id, err := pickID(a.WorkflowID, a.Name, "workflow_id")
	if err != nil {
		return nil, err
	}
	if err := h.allowMCP(call, "workflow.get", "workflow:"+id); err != nil {
		return nil, err
	}
	rec, err := h.d.Workflows.Get(ctx, id)
	if err != nil {
		return nil, notFoundAs(err, "workflow", id)
	}
	steps := make([]stepSummary, 0, len(rec.Definition.Steps))
	for _, s := range rec.Definition.Steps {
		steps = append(steps, stepSummary{ID: s.ID, Name: s.Name, Type: s.Type, DependsOn: s.DependsOn})
	}
	return jsonResult(map[string]any{"workflow": summaryOf(rec), "steps": steps}), nil
}

func (h *Handler) mcpRunWorkflow(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		WorkflowID string         `json:"workflow_id"`
		Name       string         `json:"name"`
		Inputs     map[string]any `json:"inputs"`
		DryRun     bool           `json:"dry_run"`
		WaitMS     int            `json:"wait_ms"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	id, err := pickID(a.WorkflowID, a.Name, "workflow_id")
	if err != nil {
		return nil, err
	}
	action := "workflow.run"
	if a.DryRun {
		action = "workflow.dry_run"
	}
	if err := h.allowMCP(call, action, "workflow:"+id); err != nil {
		return nil, err
	}
	rec, err := h.d.Workflows.Get(ctx, id)
	if err != nil {
		return nil, notFoundAs(err, "workflow", id)
	}
	if a.DryRun {
		imp, err := h.dryRun(ctx, rec, a.Inputs)
		if err != nil {
			return nil, err
		}
		return jsonResult(map[string]any{"dry_run": true, "impact": imp}), nil
	}
	p := call.Principal
	p.Source = contracts.SourceMCP
	run, err := h.startRun(ctx, rec, a.Inputs, p, "mcp")
	if err != nil {
		return nil, err
	}
	if d := waitMS(a.WaitMS); d > 0 {
		wctx, cancel := context.WithTimeout(ctx, d)
		if done, err := h.d.Engine.Wait(wctx, run.ID); err == nil {
			run = done
		} else if cur, err := h.d.Engine.Get(ctx, run.ID); err == nil {
			run = cur
		}
		cancel()
	}
	out := map[string]any{"run_id": run.ID, "workflow_id": run.WorkflowID, "state": run.Status}
	if run.Error != "" {
		out["error"] = run.Error
	}
	if run.Status.Terminal() {
		out["outputs"] = boundedVars(run.Vars)
	}
	return jsonResult(out), nil
}

// boundedVars returns vars, or a truncation marker when they are large.
func boundedVars(v map[string]any) any {
	if v == nil {
		return map[string]any{}
	}
	if b, err := json.Marshal(v); err != nil || len(b) > maxStepOutputBytes*4 {
		return map[string]any{"truncated": true, "bytes": len(b)}
	}
	return v
}

func (h *Handler) mcpGetRun(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		RunID        string `json:"run_id"`
		IncludeSteps *bool  `json:"include_steps"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.RunID == "" {
		return nil, mcp.InvalidParams("run_id is required")
	}
	if err := h.allowMCP(call, "run.get", "run:"+a.RunID); err != nil {
		return nil, err
	}
	if strings.HasPrefix(a.RunID, macroRunPrefix) {
		run, ok := h.macros.get(a.RunID)
		if !ok {
			return nil, contracts.Errf(contracts.ErrNotFound, "macro run "+a.RunID+" not found")
		}
		return jsonResult(map[string]any{"kind": "macro", "run": run}), nil
	}
	run, err := h.d.Engine.Get(ctx, a.RunID)
	if err != nil {
		return nil, notFoundAs(err, "run", a.RunID)
	}
	out := map[string]any{"kind": "workflow", "run": runSummary(run)}
	if waiting := waitingReason(run); waiting != nil {
		out["waiting"] = waiting
	}
	if a.IncludeSteps == nil || *a.IncludeSteps {
		out["steps"] = boundedSteps(run)
	}
	return jsonResult(out), nil
}

// waitingReason reports a pending approval of a running step.
func waitingReason(r *workflow.Run) map[string]any {
	for id, st := range r.Steps {
		if st != nil && st.Status == workflow.StepRunning && st.ApprovalID != "" {
			return map[string]any{"reason": "approval", "step_id": id, "approval_id": st.ApprovalID}
		}
	}
	return nil
}

type boundedStep struct {
	ID string `json:"id"`
	*workflow.StepState
}

func boundedSteps(r *workflow.Run) []boundedStep {
	order := make([]string, 0, len(r.Steps))
	if r.Definition != nil {
		if o, err := r.Definition.TopoOrder(); err == nil {
			order = o
		}
	}
	if len(order) != len(r.Steps) {
		order = order[:0]
		for id := range r.Steps {
			order = append(order, id)
		}
	}
	out := make([]boundedStep, 0, len(order))
	for _, id := range order {
		st := r.Steps[id]
		if st == nil {
			continue
		}
		c := *st
		if len(c.Outputs) > 0 {
			if b, err := json.Marshal(c.Outputs); err != nil || len(b) > maxStepOutputBytes {
				c.Outputs = map[string]any{"truncated": true, "bytes": len(b),
					"note": fmt.Sprintf("full outputs via GET /api/v1/runs/%s", r.ID)}
			}
		}
		out = append(out, boundedStep{ID: id, StepState: &c})
	}
	return out
}

func (h *Handler) mcpCancelRun(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		RunID string `json:"run_id"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.RunID == "" {
		return nil, mcp.InvalidParams("run_id is required")
	}
	if err := h.allowMCP(call, "run.cancel", "run:"+a.RunID); err != nil {
		return nil, err
	}
	var err error
	if strings.HasPrefix(a.RunID, macroRunPrefix) {
		err = h.macros.cancel(a.RunID)
	} else {
		err = notFoundAs(h.d.Engine.Cancel(ctx, a.RunID), "run", a.RunID)
	}
	if err != nil {
		return nil, err
	}
	return jsonResult(map[string]any{"run_id": a.RunID, "state": "cancelling"}), nil
}

func (h *Handler) mcpListSchedules(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		WorkflowID string `json:"workflow_id"`
		Enabled    *bool  `json:"enabled"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if err := h.allowMCP(call, "schedule.list", "schedule"); err != nil {
		return nil, err
	}
	return jsonResult(map[string]any{"items": filterSchedules(h.d.Scheduler.List(), a.WorkflowID, a.Enabled)}), nil
}
