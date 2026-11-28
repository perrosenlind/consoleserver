package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/expr"
	"github.com/perrosenlind/consoleserver/internal/app/macro"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Impact is the result of a dry run: a static, side-effect-free preview of
// what a run would touch. Values that depend on runtime outputs are shown as
// their template text with Unresolved=true.
type Impact struct {
	WorkflowID  string            `json:"workflow_id"`
	Steps       []StepPreview     `json:"steps"`
	Terminals   []TerminalImpact  `json:"terminals"`
	Interfaces  []InterfaceImpact `json:"interfaces"`
	Files       []FileImpact      `json:"files"`
	Commands    []CommandImpact   `json:"commands"`
	Services    []ServiceImpact   `json:"services"`
	Destructive bool              `json:"destructive"`
	Warnings    []string          `json:"warnings"`
}

// StepPreview is the per-step summary in topological order.
type StepPreview struct {
	ID          string         `json:"id"`
	Type        string         `json:"type"`
	Order       int            `json:"order"`
	Params      map[string]any `json:"params"` // rendered where possible; secrets masked
	Unresolved  []string       `json:"unresolved,omitempty"`
	Conditional bool           `json:"conditional,omitempty"` // has a condition / is gated by a branch
	WillSkip    bool           `json:"will_skip,omitempty"`   // condition statically false
	Destructive bool           `json:"destructive,omitempty"`
	SubWorkflow *Impact        `json:"sub_workflow,omitempty"`
}

type TerminalImpact struct {
	StepID     string `json:"step_id"`
	SessionID  string `json:"session_id,omitempty"`
	DeviceID   string `json:"device_id,omitempty"`
	Group      string `json:"group,omitempty"`
	Vendor     string `json:"vendor,omitempty"`
	Unresolved bool   `json:"unresolved,omitempty"`
}

type InterfaceImpact struct {
	StepID     string `json:"step_id"`
	Name       string `json:"name"`
	Unresolved bool   `json:"unresolved,omitempty"`
}

type FileImpact struct {
	StepID     string `json:"step_id"`
	Path       string `json:"path"`
	Access     string `json:"access"` // read | write
	Unresolved bool   `json:"unresolved,omitempty"`
}

type CommandImpact struct {
	StepID      string      `json:"step_id"`
	Target      string      `json:"target"` // device id, session id or group
	Text        string      `json:"text"`
	Unresolved  bool        `json:"unresolved,omitempty"`
	Secret      bool        `json:"secret,omitempty"`
	Risk        []RiskMatch `json:"risk,omitempty"`
	Destructive bool        `json:"destructive,omitempty"`
	Blocked     bool        `json:"blocked,omitempty"` // a matching rule blocks it
}

type ServiceImpact struct {
	StepID string `json:"step_id"`
	Kind   string `json:"kind"` // script | network_tool | file_transfer | config | notify | approval | sub_workflow
	Name   string `json:"name"`
}

// DryRun statically analyses def with the given (possibly partial) inputs.
// It performs no side effects: it only calls read-only dependency methods
// (DeviceResolver.LookupDevice/GroupMembers, macro.Library.GetMacro,
// DefinitionStore.GetDefinition, ConfigPreviewer.PreviewDeploy,
// RiskEvaluator.Evaluate).
func (e *Engine) DryRun(ctx context.Context, def *Definition, inputs map[string]any) (*Impact, error) {
	return e.dryRun(ctx, def, inputs, 0, nil)
}

func (e *Engine) dryRun(ctx context.Context, def *Definition, inputs map[string]any, depth int, chain []string) (*Impact, error) {
	if def == nil {
		return nil, contracts.Errf(contracts.ErrInvalid, "nil definition")
	}
	if err := def.Validate(); err != nil {
		return nil, err
	}
	imp := &Impact{WorkflowID: def.ID, Steps: []StepPreview{}, Terminals: []TerminalImpact{}, Interfaces: []InterfaceImpact{},
		Files: []FileImpact{}, Commands: []CommandImpact{}, Services: []ServiceImpact{}, Warnings: []string{}}
	// Coerce what we can; missing required inputs stay unresolved.
	in := map[string]any{}
	known := map[string]Input{}
	for _, i := range def.Inputs {
		known[i.Name] = i
	}
	for k, v := range inputs {
		spec, ok := known[k]
		if !ok {
			imp.Warnings = append(imp.Warnings, fmt.Sprintf("unknown input %q ignored", k))
			continue
		}
		c, err := coerceInput(spec, v)
		if err != nil {
			imp.Warnings = append(imp.Warnings, fmt.Sprintf("input %q: %v", k, err))
			continue
		}
		in[k] = c
	}
	for _, i := range def.Inputs {
		if _, ok := in[i.Name]; !ok && i.Default != nil {
			if c, err := coerceInput(i, i.Default); err == nil {
				in[i.Name] = c
			}
		}
	}
	run := &Run{ID: "dry-run", WorkflowID: def.ID, WorkflowName: def.Name, Definition: def, Inputs: in, Vars: map[string]any{}, Steps: map[string]*StepState{}}
	for k, v := range def.Vars {
		run.Vars[k] = v
	}
	for _, s := range def.Steps {
		run.Steps[s.ID] = &StepState{Status: StepPending}
	}
	gated := map[string]bool{}
	for i := range def.Steps {
		for _, ids := range branchLists(&def.Steps[i]) {
			for _, id := range ids {
				gated[id] = true
			}
		}
	}
	order, _ := def.topoOrder()
	for n, id := range order {
		s := def.StepByID(id)
		env := buildEnv(run)
		params, unresolved := renderLenient(s.Params, env, s.Type == "macro")
		sp := StepPreview{ID: id, Type: s.Type, Order: n, Params: maskTokens(params).(map[string]any), Unresolved: unresolved,
			Conditional: s.Condition != "" || gated[id]}
		if s.Condition != "" {
			if ok, err := expr.EvalBool(s.Condition, env); err == nil && !ok {
				sp.WillSkip = true
			}
		}
		e.previewStep(ctx, imp, &sp, s, params, env, depth, append(append([]string(nil), chain...), def.ID))
		if sp.Destructive {
			imp.Destructive = true
		}
		// Statically known set_variable values feed later steps.
		if s.Type == "set_variable" && len(unresolved) == 0 {
			for k, v := range pMap(params, "vars") {
				run.Vars[k] = v
			}
			if name := pStr(params, "name"); name != "" {
				run.Vars[name] = params["value"]
			}
		}
		imp.Steps = append(imp.Steps, sp)
	}
	for _, c := range imp.Commands {
		if c.Destructive {
			imp.Destructive = true
		}
	}
	return imp, nil
}

// renderLenient renders params, keeping templates that reference unknown
// values (e.g. outputs of steps that have not run) as raw text.
func renderLenient(params map[string]any, env expr.Env, rawMacro bool) (map[string]any, []string) {
	unres := map[string]struct{}{}
	var walk func(k string, v any) any
	walk = func(k string, v any) any {
		switch x := v.(type) {
		case string:
			if !strings.Contains(x, "${") {
				return x
			}
			r, err := expr.Render(x, env)
			if err != nil {
				if refs, rerr := expr.TemplateRefs(x); rerr == nil {
					for _, ref := range refs {
						unres[ref] = struct{}{}
					}
				}
				return x
			}
			return r
		case map[string]any:
			m := make(map[string]any, len(x))
			for kk, e := range x {
				if rawMacro && k == "" && kk == "macro" {
					m[kk] = e
					continue
				}
				m[kk] = walk(kk, e)
			}
			return m
		case []any:
			l := make([]any, len(x))
			for i, e := range x {
				l[i] = walk(k, e)
			}
			return l
		}
		return v
	}
	out, _ := walk("", params).(map[string]any)
	if out == nil {
		out = map[string]any{}
	}
	keys := make([]string, 0, len(unres))
	for k := range unres {
		// only report references that cannot be known before the run
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return out, keys
}

func maskTokens(v any) any {
	switch x := v.(type) {
	case string:
		s, _ := replaceTokens(x, func(ref string) (string, error) { return "<secret:" + ref + ">", nil })
		return s
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[k] = maskTokens(e)
		}
		return m
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			l[i] = maskTokens(e)
		}
		return l
	}
	return v
}

func unresolvedStr(p map[string]any, k string) (string, bool) {
	v := pStr(p, k)
	return maskTokens(v).(string), strings.Contains(v, "${")
}

type previewTarget struct {
	label, session, device, vendor string
	unresolved                     bool
}

func (e *Engine) previewTargets(ctx context.Context, imp *Impact, stepID string, p map[string]any) []previewTarget {
	var out []previewTarget
	if sid, u := unresolvedStr(p, "session_id"); sid != "" {
		imp.Terminals = append(imp.Terminals, TerminalImpact{StepID: stepID, SessionID: sid, Unresolved: u})
		return []previewTarget{{label: sid, session: sid, unresolved: u}}
	}
	var devices []string
	group, gu := unresolvedStr(p, "device_group")
	dev, du := unresolvedStr(p, "device")
	switch {
	case dev != "":
		if du {
			imp.Terminals = append(imp.Terminals, TerminalImpact{StepID: stepID, DeviceID: dev, Unresolved: true})
			return []previewTarget{{label: dev, device: dev, unresolved: true}}
		}
		devices = []string{dev}
	case group != "":
		if gu || e.cfg.Devices == nil {
			imp.Terminals = append(imp.Terminals, TerminalImpact{StepID: stepID, Group: group, Unresolved: true})
			return []previewTarget{{label: group, unresolved: true}}
		}
		ids, err := e.cfg.Devices.GroupMembers(ctx, group)
		if err != nil {
			imp.Warnings = append(imp.Warnings, fmt.Sprintf("step %q: group %q: %v", stepID, group, err))
		}
		devices = ids
	default:
		return nil
	}
	for _, id := range devices {
		t := previewTarget{label: id, device: id}
		if e.cfg.Devices != nil {
			if d, err := e.cfg.Devices.LookupDevice(ctx, id); err == nil {
				t.vendor = d.Inventory.Vendor.Value
			} else {
				imp.Warnings = append(imp.Warnings, fmt.Sprintf("step %q: device %q: %v", stepID, id, err))
			}
		}
		imp.Terminals = append(imp.Terminals, TerminalImpact{StepID: stepID, DeviceID: id, Group: group, Vendor: t.vendor})
		out = append(out, t)
	}
	return out
}

func (e *Engine) addCommand(imp *Impact, sp *StepPreview, t previewTarget, text string, unresolved, secret bool) {
	c := CommandImpact{StepID: sp.ID, Target: t.label, Text: text, Unresolved: unresolved || t.unresolved, Secret: secret}
	if secret {
		c.Text = "***"
	}
	if e.cfg.Risk != nil && !secret {
		c.Risk = e.cfg.Risk.Evaluate(text, t.vendor, t.device)
		for _, m := range c.Risk {
			if m.Action != contracts.RiskAllow {
				c.Destructive = true
			}
			if m.Action == contracts.RiskBlock {
				c.Blocked = true
				imp.Warnings = append(imp.Warnings, fmt.Sprintf("step %q: command %q on %s would be blocked by risk rule %s", sp.ID, text, t.label, m.RuleID))
			}
		}
		if len(c.Risk) > 0 {
			c.Destructive = true
		}
	}
	if c.Destructive {
		sp.Destructive = true
	}
	imp.Commands = append(imp.Commands, c)
}

func (e *Engine) previewStep(ctx context.Context, imp *Impact, sp *StepPreview, s *Step, p map[string]any, env expr.Env, depth int, chain []string) {
	svc := func(kind, name string) {
		imp.Services = append(imp.Services, ServiceImpact{StepID: s.ID, Kind: kind, Name: name})
	}
	iface := func() {
		if v, u := unresolvedStr(p, "interface"); v != "" {
			imp.Interfaces = append(imp.Interfaces, InterfaceImpact{StepID: s.ID, Name: v, Unresolved: u})
		}
	}
	file := func(key, access string) {
		if v, u := unresolvedStr(p, key); v != "" {
			imp.Files = append(imp.Files, FileImpact{StepID: s.ID, Path: v, Access: access, Unresolved: u})
		}
	}
	switch s.Type {
	case "macro":
		targets := e.previewTargets(ctx, imp, s.ID, p)
		m, err := e.previewMacro(ctx, p)
		if err != nil {
			imp.Warnings = append(imp.Warnings, fmt.Sprintf("step %q: %v", s.ID, err))
			return
		}
		menv := expr.Env{"vars": anyVars(m.Vars, pMap(p, "vars")), "inputs": resolvedOnly(pMap(p, "inputs"))}
		for _, t := range targets {
			if m.Vendor != "" && t.vendor != "" && !strings.EqualFold(m.Vendor, t.vendor) {
				imp.Warnings = append(imp.Warnings, fmt.Sprintf("step %q: macro is for vendor %q but %s is %q", s.ID, m.Vendor, t.label, t.vendor))
			}
			for _, c := range m.SentCommands(menv) {
				e.addCommand(imp, sp, t, maskTokens(c.Text).(string), c.Unresolved, c.Secret)
			}
		}
	case "send_expect":
		targets := e.previewTargets(ctx, imp, s.ID, p)
		text, u := unresolvedStr(p, "text")
		for _, t := range targets {
			e.addCommand(imp, sp, t, text, u, pBool(p, "secret", false))
		}
	case "config_capture":
		e.previewTargets(ctx, imp, s.ID, p)
		svc("config", "capture")
		imp.Files = append(imp.Files, FileImpact{StepID: s.ID, Path: "configs/ (captured configuration)", Access: "write"})
	case "config_deploy":
		targets := e.previewTargets(ctx, imp, s.ID, p)
		svc("config", "deploy")
		sp.Destructive = true
		file("config_path", "read")
		imp.Files = append(imp.Files, FileImpact{StepID: s.ID, Path: "configs/ (mandatory pre-change backup)", Access: "write"})
		pv, ok := e.cfg.Configs.(ConfigPreviewer)
		path, pu := unresolvedStr(p, "config_path")
		if !ok || pu || len(targets) == 0 {
			imp.Warnings = append(imp.Warnings, fmt.Sprintf("step %q: deploy commands not previewed", s.ID))
			return
		}
		t := targets[0]
		prev, err := pv.PreviewDeploy(ctx, ConfigDeployRequest{DeviceID: t.device, SessionID: t.session, ConfigPath: path, Rollback: pBool(p, "rollback", true)})
		if err != nil {
			imp.Warnings = append(imp.Warnings, fmt.Sprintf("step %q: preview: %v", s.ID, err))
			return
		}
		for _, c := range prev.Commands {
			e.addCommand(imp, sp, t, c, t.unresolved, false)
		}
	case "script":
		name, _ := unresolvedStr(p, "script_id")
		svc("script", name)
		imp.Warnings = append(imp.Warnings, fmt.Sprintf("step %q: effects of script %q cannot be previewed", s.ID, name))
	case "network_tool":
		name, _ := unresolvedStr(p, "tool")
		svc("network_tool", name)
		iface()
	case "file_transfer":
		proto, _ := unresolvedStr(p, "protocol")
		svc("file_transfer", proto)
		iface()
		if pStr(p, "direction") == "get" {
			file("local_path", "write")
		} else {
			file("local_path", "read")
		}
	case "notify":
		ch, _ := unresolvedStr(p, "channel")
		svc("notify", ch)
	case "approval":
		svc("approval", s.ID)
	case "sub_workflow":
		id, u := unresolvedStr(p, "workflow_id")
		svc("sub_workflow", id)
		if u || e.cfg.Definitions == nil {
			return
		}
		if depth+1 > maxSubflowDepth {
			imp.Warnings = append(imp.Warnings, fmt.Sprintf("step %q: sub_workflow nesting too deep", s.ID))
			return
		}
		for _, a := range chain {
			if a == id {
				imp.Warnings = append(imp.Warnings, fmt.Sprintf("step %q: sub_workflow cycle via %q", s.ID, id))
				return
			}
		}
		def, err := e.cfg.Definitions.GetDefinition(ctx, id)
		if err != nil {
			imp.Warnings = append(imp.Warnings, fmt.Sprintf("step %q: %v", s.ID, err))
			return
		}
		childInputs := map[string]any{}
		for k, v := range pMap(p, "inputs") {
			if !isTemplated(v) {
				childInputs[k] = v
			}
		}
		sub, err := e.dryRun(ctx, def, childInputs, depth+1, chain)
		if err != nil {
			imp.Warnings = append(imp.Warnings, fmt.Sprintf("step %q: %v", s.ID, err))
			return
		}
		sp.SubWorkflow = sub
		prefix := s.ID + "/"
		for _, t := range sub.Terminals {
			t.StepID = prefix + t.StepID
			imp.Terminals = append(imp.Terminals, t)
		}
		for _, c := range sub.Commands {
			c.StepID = prefix + c.StepID
			imp.Commands = append(imp.Commands, c)
		}
		for _, f := range sub.Files {
			f.StepID = prefix + f.StepID
			imp.Files = append(imp.Files, f)
		}
		for _, i := range sub.Interfaces {
			i.StepID = prefix + i.StepID
			imp.Interfaces = append(imp.Interfaces, i)
		}
		for _, sv := range sub.Services {
			sv.StepID = prefix + sv.StepID
			imp.Services = append(imp.Services, sv)
		}
		for _, w := range sub.Warnings {
			imp.Warnings = append(imp.Warnings, prefix+w)
		}
		if sub.Destructive {
			sp.Destructive = true
		}
	}
}

func (e *Engine) previewMacro(ctx context.Context, p map[string]any) (*macro.Macro, error) {
	if inline := pMap(p, "macro"); inline != nil {
		b, _ := json.Marshal(inline)
		return parseMacroDoc(b)
	}
	id, u := unresolvedStr(p, "macro_id")
	if u {
		return nil, fmt.Errorf("macro id %q is unresolved", id)
	}
	if e.cfg.Macros == nil {
		return nil, fmt.Errorf("no macro library configured")
	}
	return e.cfg.Macros.GetMacro(ctx, id)
}

// resolvedOnly drops values that are still unrendered templates.
func resolvedOnly(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		if !isTemplated(v) {
			out[k] = v
		}
	}
	return out
}

func anyVars(base map[string]string, over map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range over {
		if !isTemplated(v) {
			out[k] = expr.String(v)
		}
	}
	return out
}
