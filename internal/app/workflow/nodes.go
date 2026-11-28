package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/expr"
	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/app/workflow/clock"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Exec is the context handed to a node executor for one attempt.
type Exec struct {
	Engine     *Engine
	RunID      string
	WorkflowID string
	Step       *Step
	Params     map[string]any // rendered, secrets resolved
	Attempt    int
	Principal  contracts.Principal // Source=WORKFLOW
	Redact     []string            // resolved secret plaintexts
	ApprovalID string              // persisted approval id (approval nodes)
	depth      int
	chain      []string
	coord      *coord
	env        expr.Env
}

// checkpoint applies fn to the step's persisted state and saves the run
// before returning (used to persist approval / child-run ids before waiting).
func (x *Exec) checkpoint(ctx context.Context, fn func(*StepState)) error {
	cp := checkpoint{id: x.Step.ID, fn: fn, ack: make(chan struct{})}
	select {
	case x.coord.checkpoints <- cp:
	case <-ctx.Done():
		return ctx.Err()
	}
	<-cp.ack
	return nil
}

var errApprovalDenied = errors.New("approval not granted")

type execFunc func(ctx context.Context, x *Exec) (map[string]any, error)

// ---- terminals ----

func (x *Exec) targets(ctx context.Context) ([]macro.Target, error) {
	e := x.Engine
	if sid := pStr(x.Params, "session_id"); sid != "" {
		return []macro.Target{{SessionID: sid}}, nil
	}
	var devices []string
	if d := pStr(x.Params, "device"); d != "" {
		devices = []string{d}
	} else if g := pStr(x.Params, "device_group"); g != "" {
		if e.cfg.Devices == nil {
			return nil, unavailable("device resolver")
		}
		ids, err := e.cfg.Devices.GroupMembers(ctx, g)
		if err != nil {
			return nil, fmt.Errorf("group %q: %w", g, err)
		}
		if len(ids) == 0 {
			return nil, invalid("device group %q is empty", g)
		}
		devices = ids
	} else {
		return nil, invalid("one of session_id, device or device_group is required")
	}
	if e.cfg.Devices == nil {
		return nil, unavailable("device resolver")
	}
	out := make([]macro.Target, 0, len(devices))
	for _, id := range devices {
		dev, err := e.cfg.Devices.LookupDevice(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("device %q: %w", id, err)
		}
		sid, err := e.cfg.Devices.SessionFor(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("session for device %q: %w", id, err)
		}
		out = append(out, macro.Target{DeviceID: id, SessionID: sid, Vendor: dev.Inventory.Vendor.Value})
	}
	return out, nil
}

func (x *Exec) runMacro(ctx context.Context, m *macro.Macro, vars map[string]string) (map[string]any, error) {
	e := x.Engine
	if e.cfg.Broker == nil {
		return nil, unavailable("broker")
	}
	targets, err := x.targets(ctx)
	if err != nil {
		return nil, err
	}
	r := &macro.Runner{Broker: e.cfg.Broker, Clock: e.clk, Logger: e.log}
	if e.cfg.Approvals != nil {
		r.Approvals = e.cfg.Approvals
	}
	opts := macro.Options{
		Source: contracts.SourceWorkflow, PrincipalName: x.Principal.Name, ClientID: x.Principal.ClientID,
		Vars: vars, Inputs: pMap(x.Params, "inputs"), Redact: x.Redact, ApprovalTimeout: e.cfg.ApprovalTimeout,
	}
	if len(targets) == 1 && pStr(x.Params, "device_group") == "" {
		opts.Vendor = targets[0].Vendor
		res, err := r.Run(ctx, targets[0].SessionID, m, opts)
		out := map[string]any{"status": string(res.Status), "vars": res.Vars, "output": res.Output(), "session_id": targets[0].SessionID}
		if targets[0].DeviceID != "" {
			out["device"] = targets[0].DeviceID
		}
		if v, ok := res.Vars["match"]; ok {
			out["match"] = v
		}
		return out, err
	}
	par, err := pInt(x.Params, "parallelism", 4)
	if err != nil {
		return nil, invalid("%v", err)
	}
	opts.ClientID = ""
	results := r.RunGroup(ctx, targets, m, opts, par)
	var list []any
	failed := 0
	var firstErr error
	for _, tr := range results {
		item := map[string]any{"device": tr.Target.DeviceID, "session_id": tr.Target.SessionID, "status": string(tr.Result.Status), "vars": tr.Result.Vars}
		if tr.Err != nil {
			failed++
			item["error"] = tr.Result.Error
			if firstErr == nil {
				firstErr = fmt.Errorf("device %q: %w", tr.Target.DeviceID, tr.Err)
			}
		}
		list = append(list, item)
	}
	out := map[string]any{"results": list, "succeeded": int64(len(results) - failed), "failed": int64(failed)}
	if failed > 0 {
		return out, fmt.Errorf("macro failed on %d of %d targets: %w", failed, len(results), firstErr)
	}
	return out, nil
}

func stringVars(m map[string]any) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = expr.String(v)
	}
	return out
}

func execMacro(ctx context.Context, x *Exec) (map[string]any, error) {
	m, err := x.loadMacro(ctx)
	if err != nil {
		return nil, err
	}
	return x.runMacro(ctx, m, stringVars(pMap(x.Params, "vars")))
}

func (x *Exec) loadMacro(ctx context.Context) (*macro.Macro, error) {
	if inline := pMap(x.Params, "macro"); inline != nil {
		b, err := json.Marshal(inline)
		if err != nil {
			return nil, invalid("inline macro: %v", err)
		}
		m, err := macro.Parse(b)
		if err != nil {
			return nil, Permanent(err)
		}
		return m, nil
	}
	id := pStr(x.Params, "macro_id")
	if x.Engine.cfg.Macros == nil {
		return nil, unavailable("macro library")
	}
	m, err := x.Engine.cfg.Macros.GetMacro(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("macro %q: %w", id, err)
	}
	return m, nil
}

func sendExpectMacro(p map[string]any) (*macro.Macro, error) {
	timeout, err := pDur(p, "timeout", macro.DefaultTimeout)
	if err != nil {
		return nil, invalid("%v", err)
	}
	nl := true
	if _, ok := p["newline"]; ok {
		nl = pBool(p, "newline", true)
	}
	m := &macro.Macro{ID: "send_expect", Newline: pStr(p, "newline_sequence"), Steps: []macro.Step{
		{Op: macro.OpSend, Text: escapeTemplate(pStr(p, "text")), Newline: &nl, Secret: pBool(p, "secret", false)},
	}}
	if exp := pStr(p, "expect"); exp != "" {
		m.Steps = append(m.Steps, macro.Step{Op: macro.OpWaitFor, Pattern: escapeTemplate(exp), Regex: pBool(p, "regex", true),
			Timeout: contracts.Duration(timeout), Var: "match", Group: "0"})
	}
	return m, nil
}

// escapeTemplate prevents already-rendered text from being interpreted as a
// template a second time by the macro engine.
func escapeTemplate(s string) string { return strings.ReplaceAll(s, "${", "$${") }

func execSendExpect(ctx context.Context, x *Exec) (map[string]any, error) {
	m, err := sendExpectMacro(x.Params)
	if err != nil {
		return nil, err
	}
	return x.runMacro(ctx, m, nil)
}

// ---- services ----

func execScript(ctx context.Context, x *Exec) (map[string]any, error) {
	if x.Engine.cfg.Scripts == nil {
		return nil, unavailable("script runner")
	}
	to, err := pDur(x.Params, "timeout", 0)
	if err != nil {
		return nil, invalid("%v", err)
	}
	res, err := x.Engine.cfg.Scripts.RunScript(ctx, ScriptRequest{ScriptID: pStr(x.Params, "script_id"), Args: pMap(x.Params, "args"), Timeout: to, Principal: x.Principal})
	if err != nil {
		return nil, err
	}
	out := map[string]any{"exit_code": int64(res.ExitCode), "stdout": res.Stdout, "stderr": res.Stderr, "outputs": res.Outputs}
	if res.Outputs == nil {
		out["outputs"] = map[string]any{}
	}
	if res.ExitCode != 0 {
		return out, fmt.Errorf("script exited with code %d", res.ExitCode)
	}
	return out, nil
}

func execTool(ctx context.Context, x *Exec) (map[string]any, error) {
	if x.Engine.cfg.Tools == nil {
		return nil, unavailable("network tool runner")
	}
	to, err := pDur(x.Params, "timeout", 0)
	if err != nil {
		return nil, invalid("%v", err)
	}
	res, err := x.Engine.cfg.Tools.RunTool(ctx, ToolRequest{Tool: pStr(x.Params, "tool"), Target: pStr(x.Params, "target"),
		Interface: pStr(x.Params, "interface"), Args: pMap(x.Params, "args"), Timeout: to, Principal: x.Principal})
	if err != nil {
		return nil, err
	}
	data := res.Data
	if data == nil {
		data = map[string]any{}
	}
	out := map[string]any{"success": res.Success, "output": res.Output, "data": data}
	if !res.Success {
		return out, fmt.Errorf("%s did not succeed", pStr(x.Params, "tool"))
	}
	return out, nil
}

func execTransfer(ctx context.Context, x *Exec) (map[string]any, error) {
	if x.Engine.cfg.Transfers == nil {
		return nil, unavailable("transfer runner")
	}
	to, err := pDur(x.Params, "timeout", 0)
	if err != nil {
		return nil, invalid("%v", err)
	}
	port, err := pInt(x.Params, "port", 0)
	if err != nil {
		return nil, invalid("%v", err)
	}
	res, err := x.Engine.cfg.Transfers.Transfer(ctx, TransferRequest{
		Protocol: pStr(x.Params, "protocol"), Direction: pStr(x.Params, "direction"), Host: pStr(x.Params, "host"), Port: port,
		Username: pStr(x.Params, "username"), Password: pStr(x.Params, "password"), RemotePath: pStr(x.Params, "remote_path"),
		LocalPath: pStr(x.Params, "local_path"), Interface: pStr(x.Params, "interface"), Timeout: to, Principal: x.Principal,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"bytes": res.Bytes, "local_path": res.LocalPath, "sha256": res.SHA256}, nil
}

func (x *Exec) configTarget(ctx context.Context) (string, string, error) {
	if sid := pStr(x.Params, "session_id"); sid != "" {
		return pStr(x.Params, "device"), sid, nil
	}
	dev := pStr(x.Params, "device")
	if dev == "" {
		return "", "", invalid("device or session_id is required")
	}
	if x.Engine.cfg.Devices == nil {
		return dev, "", nil // the config manager resolves the session itself
	}
	sid, err := x.Engine.cfg.Devices.SessionFor(ctx, dev)
	if err != nil {
		return "", "", fmt.Errorf("session for device %q: %w", dev, err)
	}
	return dev, sid, nil
}

func execConfigCapture(ctx context.Context, x *Exec) (map[string]any, error) {
	if x.Engine.cfg.Configs == nil {
		return nil, unavailable("config manager")
	}
	dev, sid, err := x.configTarget(ctx)
	if err != nil {
		return nil, err
	}
	res, err := x.Engine.cfg.Configs.Capture(ctx, ConfigCaptureRequest{DeviceID: dev, SessionID: sid, Method: pStr(x.Params, "method"), Principal: x.Principal})
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": res.Path, "size": res.Size, "sha256": res.SHA256}, nil
}

func deployRequest(p map[string]any, dev, sid string, pr contracts.Principal) ConfigDeployRequest {
	return ConfigDeployRequest{DeviceID: dev, SessionID: sid, ConfigPath: pStr(p, "config_path"),
		Verify: pStrList(p, "verify"), Rollback: pBool(p, "rollback", true), Principal: pr}
}

func execConfigDeploy(ctx context.Context, x *Exec) (map[string]any, error) {
	if x.Engine.cfg.Configs == nil {
		return nil, unavailable("config manager")
	}
	dev, sid, err := x.configTarget(ctx)
	if err != nil {
		return nil, err
	}
	res, err := x.Engine.cfg.Configs.Deploy(ctx, deployRequest(x.Params, dev, sid, x.Principal))
	out := map[string]any{"backup_path": res.BackupPath, "applied": res.Applied, "verified": res.Verified, "rolled_back": res.RolledBack, "commands": int64(res.Commands)}
	if err != nil {
		return out, err
	}
	if res.RolledBack {
		return out, errors.New("verification failed; configuration rolled back")
	}
	return out, nil
}

func execNotify(ctx context.Context, x *Exec) (map[string]any, error) {
	if x.Engine.cfg.Notifier == nil {
		return nil, unavailable("notifier")
	}
	err := x.Engine.cfg.Notifier.Notify(ctx, Notification{Channel: pStr(x.Params, "channel"), Title: pStr(x.Params, "title"),
		Message: pStr(x.Params, "message"), Severity: pStr(x.Params, "severity"), Data: pMap(x.Params, "data")})
	if err != nil {
		return nil, err
	}
	return map[string]any{"sent": true}, nil
}

func execApproval(ctx context.Context, x *Exec) (map[string]any, error) {
	g := x.Engine.cfg.Approvals
	if g == nil {
		return nil, unavailable("approval gate")
	}
	timeout, err := pDur(x.Params, "timeout", x.Engine.cfg.ApprovalTimeout)
	if err != nil {
		return nil, invalid("%v", err)
	}
	id := x.ApprovalID
	if id == "" {
		id, err = g.RequestApproval(ctx, ApprovalRequest{RunID: x.RunID, StepID: x.Step.ID, WorkflowID: x.WorkflowID,
			Action: "workflow.approval", Message: pStr(x.Params, "message"), DeviceID: pStr(x.Params, "device"),
			Context: pMap(x.Params, "context"), ExpiresIn: timeout})
		if err != nil {
			return nil, fmt.Errorf("request approval: %w", err)
		}
		if err := x.checkpoint(ctx, func(st *StepState) { st.ApprovalID = id }); err != nil {
			return nil, err
		}
	}
	actx, cancel := clock.WithTimeout(ctx, x.Engine.clk, timeout)
	defer cancel()
	st, err := g.WaitApproval(actx, id)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if actx.Err() != nil {
			st = contracts.ApprovalExpired
		} else {
			return nil, fmt.Errorf("wait for approval %s: %w", id, err)
		}
	}
	out := map[string]any{"approval_id": id, "state": string(st)}
	if st != contracts.ApprovalApproved {
		return out, fmt.Errorf("%w: approval %s is %s", errApprovalDenied, id, st)
	}
	return out, nil
}

func execWait(ctx context.Context, x *Exec) (map[string]any, error) {
	d, err := pDur(x.Params, "duration", 0)
	if err != nil {
		return nil, invalid("%v", err)
	}
	if err := clock.Sleep(ctx, x.Engine.clk, d); err != nil {
		return nil, err
	}
	return map[string]any{"waited": d.String()}, nil
}

func execNoop(ctx context.Context, x *Exec) (map[string]any, error) { return map[string]any{}, nil }

func execJoin(ctx context.Context, x *Exec) (map[string]any, error) {
	mode, _ := joinParams(x.Step)
	ok := 0
	for _, d := range x.Step.DependsOn {
		if x.env != nil {
			if s, _ := x.env["steps"].(map[string]any)[d].(map[string]any); s != nil && s["status"] == string(StepSucceeded) {
				ok++
			}
		}
	}
	return map[string]any{"mode": mode, "succeeded": int64(ok)}, nil
}

func execCondition(ctx context.Context, x *Exec) (map[string]any, error) {
	src := expr.String(x.Step.Params["expression"])
	ok, err := expr.EvalBool(src, x.env)
	if err != nil {
		return nil, invalid("expression: %v", err)
	}
	branch := "else"
	if ok {
		branch = "then"
	}
	return map[string]any{"result": ok, "branch": branch}, nil
}

func execBranch(ctx context.Context, x *Exec) (map[string]any, error) {
	list, _ := x.Step.Params["branches"].([]any)
	for i, b := range list {
		bm, _ := b.(map[string]any)
		ok, err := expr.EvalBool(expr.String(bm["when"]), x.env)
		if err != nil {
			return nil, invalid("branch %d: %v", i, err)
		}
		if ok {
			return map[string]any{"branch": expr.String(bm["name"])}, nil
		}
	}
	return map[string]any{"branch": "default"}, nil
}

// branchLists maps branch names to the step ids they gate.
func branchLists(s *Step) map[string][]string {
	out := map[string][]string{}
	switch s.Type {
	case "condition":
		out["then"] = pStrList(s.Params, "then")
		out["else"] = pStrList(s.Params, "else")
	case "branch":
		list, _ := s.Params["branches"].([]any)
		for _, b := range list {
			bm, _ := b.(map[string]any)
			out[expr.String(bm["name"])] = pStrList(bm, "steps")
		}
		out["default"] = pStrList(s.Params, "default")
	}
	return out
}

func execSetVariable(ctx context.Context, x *Exec) (map[string]any, error) {
	out := map[string]any{}
	for k, v := range pMap(x.Params, "vars") {
		out[k] = v
	}
	if name := pStr(x.Params, "name"); name != "" {
		out[name] = x.Params["value"]
	}
	return out, nil
}

func execFail(ctx context.Context, x *Exec) (map[string]any, error) {
	msg := pStr(x.Params, "message")
	if msg == "" {
		msg = "workflow failed by fail step"
	}
	return nil, Permanent(errors.New(msg))
}

func execSubWorkflow(ctx context.Context, x *Exec) (map[string]any, error) {
	e := x.Engine
	if e.cfg.Definitions == nil {
		return nil, unavailable("workflow definition store")
	}
	id := pStr(x.Params, "workflow_id")
	if x.depth+1 > maxSubflowDepth {
		return nil, invalid("sub_workflow nesting deeper than %d", maxSubflowDepth)
	}
	for _, a := range x.chain {
		if a == id {
			return nil, invalid("sub_workflow cycle: %s -> %s", strings.Join(x.chain, " -> "), id)
		}
	}
	def, err := e.cfg.Definitions.GetDefinition(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("workflow %q: %w", id, err)
	}
	trig := Trigger{Type: "sub_workflow", Principal: x.Principal, ParentRunID: x.RunID, ParentStepID: x.Step.ID, Chain: x.chain}
	child, err := e.newRun(def, pMap(x.Params, "inputs"), trig)
	if err != nil {
		return nil, Permanent(err)
	}
	ctl := e.register(child.ID)
	if ctl == nil {
		return nil, ErrClosed
	}
	if err := x.checkpoint(ctx, func(st *StepState) { st.ChildRunID = child.ID }); err != nil {
		e.unregister(child.ID)
		return nil, err
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			ctl.cancel(errUserCancel)
		case <-stop:
		}
	}()
	_ = e.save(child)
	child = e.execute(child, x.depth+1)
	steps := map[string]any{}
	for sid, st := range child.Steps {
		steps[sid] = st.Outputs
	}
	out := map[string]any{"run_id": child.ID, "status": string(child.Status), "vars": child.Vars, "steps": steps}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if child.Status != RunSucceeded {
		return out, fmt.Errorf("sub_workflow %q %s: %s", id, child.Status, child.Error)
	}
	return out, nil
}

var parseMacroDoc = macro.Parse
