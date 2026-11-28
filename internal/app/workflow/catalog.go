package workflow

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/expr"
)

// NodeSpec describes a node type for the graphical editor.
type NodeSpec struct {
	Type        string `json:"type"`
	Title       string `json:"title"`
	Category    string `json:"category"` // terminal | service | flow | data | human
	Description string `json:"description"`
	// Idempotent node types are re-executed when a run resumes after a
	// restart; others are marked interrupted.
	Idempotent bool `json:"idempotent"`
	// Terminal nodes send input to console sessions.
	Terminal bool            `json:"terminal"`
	Params   json.RawMessage `json:"params"` // JSON Schema of step.params
	Outputs  []string        `json:"outputs"`
}

type nodeSpec struct {
	NodeSpec
	exec     execFunc
	validate func(d *Definition, s *Step) []string
	// rawSecrets: secret tokens are converted back to references instead of
	// being resolved (sub_workflow passes references to the child run).
	rawSecrets bool
}

//go:embed schema.json
var schemaJSON []byte

// Schema returns the JSON Schema (draft 2020-12) for workflow definitions.
func Schema() []byte { return append([]byte(nil), schemaJSON...) }

type obj map[string]any

func str(desc string) obj { return obj{"type": "string", "description": desc} }

func strEnum(desc string, vals ...string) obj {
	return obj{"type": "string", "description": desc, "enum": vals}
}

func durProp(desc string) obj {
	return obj{"type": []string{"string", "number"}, "description": desc + " (Go duration like \"30s\" or seconds)"}
}

func boolProp(desc string) obj {
	return obj{"type": []string{"boolean", "string"}, "description": desc}
}

func intProp(desc string) obj { return obj{"type": []string{"integer", "string"}, "description": desc} }

func mapProp(desc string) obj { return obj{"type": "object", "description": desc} }

func listProp(desc string) obj {
	return obj{"type": "array", "items": obj{"type": "string"}, "description": desc}
}

var targetProps = obj{
	"session_id":   str("Broker session id"),
	"device":       str("Device id (resolved to a session)"),
	"device_group": str("Device group id (runs on every member)"),
	"parallelism":  intProp("Max concurrent devices for groups (default 4)"),
}

func schema(props obj, required ...string) json.RawMessage {
	s := obj{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	b, err := json.Marshal(s)
	if err != nil {
		panic(err)
	}
	return b
}

func merge(a, b obj) obj {
	out := obj{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

var catalog []*nodeSpec

var catalogByType = map[string]*nodeSpec{}

func init() {
	catalog = []*nodeSpec{
		{NodeSpec: NodeSpec{Type: "macro", Title: "Run macro", Category: "terminal", Terminal: true,
			Description: "Run a stored or inline expect-like macro on a session, device or device group.",
			Params: schema(merge(targetProps, obj{
				"macro_id": str("Stored macro id"), "macro": mapProp("Inline macro definition"),
				"vars": mapProp("Macro variable overrides"), "inputs": mapProp("Values visible to macro templates as inputs.*"),
			})), Outputs: []string{"status", "vars", "output", "session_id", "device", "results", "succeeded", "failed"}},
			exec: execMacro, validate: validateMacro},
		{NodeSpec: NodeSpec{Type: "send_expect", Title: "Send and expect", Category: "terminal", Terminal: true,
			Description: "Send one line and optionally wait for a regex (or literal) in the output.",
			Params: schema(merge(targetProps, obj{
				"text": str("Text to send"), "expect": str("Pattern to wait for"), "regex": boolProp("Pattern is a regex (default true)"),
				"timeout": durProp("Wait timeout (default 30s)"), "newline": boolProp("Append newline (default true)"),
				"newline_sequence": str("Newline sequence (default \\r)"), "secret": boolProp("Mask the sent text in transcripts"),
			}), "text"), Outputs: []string{"status", "output", "match", "session_id", "device", "results"}},
			exec: execSendExpect, validate: validateTarget},
		{NodeSpec: NodeSpec{Type: "script", Title: "Run script", Category: "service",
			Description: "Run a library shell/Python script; non-zero exit fails the step.",
			Params:      schema(obj{"script_id": str("Script id"), "args": mapProp("Script parameters"), "timeout": durProp("Timeout")}, "script_id"),
			Outputs:     []string{"exit_code", "stdout", "stderr", "outputs"}}, exec: execScript},
		{NodeSpec: NodeSpec{Type: "network_tool", Title: "Network tool", Category: "service",
			Description: "Run a network tool (ping, traceroute, dns, port_check, ...).",
			Params: schema(obj{"tool": str("Tool name"), "target": str("Target host/IP"), "interface": str("Source interface"),
				"args": mapProp("Tool arguments"), "timeout": durProp("Timeout")}, "tool"),
			Outputs: []string{"success", "output", "data"}}, exec: execTool},
		{NodeSpec: NodeSpec{Type: "file_transfer", Title: "File transfer", Category: "service",
			Description: "TFTP/FTP/SFTP/SCP client transfer between the file store and a device.",
			Params: schema(obj{"protocol": strEnum("Protocol", "tftp", "ftp", "sftp", "scp"), "direction": strEnum("get = device to store, put = store to device", "get", "put"),
				"host": str("Remote host"), "port": intProp("Remote port"), "username": str("User"), "password": str("Password (use a secret input)"),
				"remote_path": str("Remote path"), "local_path": str("Path in the file store"), "interface": str("Source interface"), "timeout": durProp("Timeout")},
				"protocol", "direction", "host", "remote_path", "local_path"),
			Outputs: []string{"bytes", "local_path", "sha256"}}, exec: execTransfer, validate: validateTransfer},
		{NodeSpec: NodeSpec{Type: "config_capture", Title: "Capture config", Category: "terminal", Terminal: true,
			Description: "Capture the running configuration with the vendor procedure and store it as a file.",
			Params:      schema(obj{"device": str("Device id"), "session_id": str("Session id"), "method": str("Vendor capture procedure")}),
			Outputs:     []string{"path", "size", "sha256"}}, exec: execConfigCapture, validate: validateConfigTarget},
		{NodeSpec: NodeSpec{Type: "config_deploy", Title: "Deploy config", Category: "terminal", Terminal: true,
			Description: "Apply a stored configuration (with mandatory pre-change backup, verification and rollback).",
			Params: schema(obj{"device": str("Device id"), "session_id": str("Session id"), "config_path": str("Config file in the store"),
				"verify": listProp("Verification checks"), "rollback": boolProp("Roll back on failed verification (default true)")}, "config_path"),
			Outputs: []string{"backup_path", "applied", "verified", "rolled_back", "commands"}}, exec: execConfigDeploy, validate: validateConfigTarget},
		{NodeSpec: NodeSpec{Type: "wait", Title: "Wait", Category: "flow", Idempotent: true,
			Description: "Wait for a fixed duration.", Params: schema(obj{"duration": durProp("Duration")}, "duration"),
			Outputs: []string{"waited"}}, exec: execWait, validate: validateDuration},
		{NodeSpec: NodeSpec{Type: "delay", Title: "Delay", Category: "flow", Idempotent: true,
			Description: "Alias of wait.", Params: schema(obj{"duration": durProp("Duration")}, "duration"),
			Outputs: []string{"waited"}}, exec: execWait, validate: validateDuration},
		{NodeSpec: NodeSpec{Type: "condition", Title: "Condition", Category: "flow", Idempotent: true,
			Description: "Evaluate an expression; steps listed in the non-selected of then/else are skipped.",
			Params: schema(obj{"expression": str("Expression, e.g. steps.ping.outputs.success == true"),
				"then": listProp("Step ids run when true"), "else": listProp("Step ids run when false")}, "expression"),
			Outputs: []string{"result", "branch"}}, exec: execCondition, validate: validateCondition},
		{NodeSpec: NodeSpec{Type: "branch", Title: "Branch", Category: "flow", Idempotent: true,
			Description: "Select the first branch whose 'when' is truthy (else 'default'); other branches' steps are skipped.",
			Params: schema(obj{"branches": obj{"type": "array", "items": obj{"type": "object", "required": []string{"name", "when"},
				"properties": obj{"name": str("Branch name"), "when": str("Expression"), "steps": listProp("Step ids")}}},
				"default": listProp("Step ids of the default branch")}, "branches"),
			Outputs: []string{"branch"}}, exec: execBranch, validate: validateBranch},
		{NodeSpec: NodeSpec{Type: "parallel", Title: "Parallel", Category: "flow", Idempotent: true,
			Description: "Fan-out marker: steps depending on it run in parallel (bounded by the run's concurrency).",
			Params:      schema(obj{}), Outputs: []string{}}, exec: execNoop},
		{NodeSpec: NodeSpec{Type: "join", Title: "Join", Category: "flow", Idempotent: true,
			Description: "Wait for dependencies: all, any, or n_of_m.",
			Params:      schema(obj{"mode": strEnum("Join mode", "all", "any", "n_of_m"), "n": intProp("Required successes for n_of_m")}),
			Outputs:     []string{"mode", "succeeded"}}, exec: execJoin, validate: validateJoin},
		{NodeSpec: NodeSpec{Type: "notify", Title: "Notify", Category: "service",
			Description: "Send a webhook/ntfy notification.",
			Params: schema(obj{"channel": str("Notifier target id"), "title": str("Title"), "message": str("Message"),
				"severity": strEnum("Severity", "info", "notice", "warning", "error", "critical"), "data": mapProp("Extra data")}, "message"),
			Outputs: []string{"sent"}}, exec: execNotify},
		{NodeSpec: NodeSpec{Type: "approval", Title: "Approval", Category: "human", Idempotent: true,
			Description: "Pause until an operator approves in the approval queue; denial or expiry fails the step.",
			Params: schema(obj{"message": str("What is being approved"), "device": str("Related device"), "timeout": durProp("Expiry (default 1h)"),
				"context": mapProp("Context shown to the approver")}, "message"),
			Outputs: []string{"approval_id", "state"}}, exec: execApproval},
		{NodeSpec: NodeSpec{Type: "set_variable", Title: "Set variable", Category: "data", Idempotent: true,
			Description: "Set run variables (vars.*) from expressions.",
			Params:      schema(obj{"vars": mapProp("Variables to set"), "name": str("Single variable name"), "value": obj{"description": "Single variable value"}}),
			Outputs:     []string{}}, exec: execSetVariable, validate: validateSetVariable},
		{NodeSpec: NodeSpec{Type: "sub_workflow", Title: "Sub-workflow", Category: "flow",
			Description: "Run another workflow inline and wait for it.",
			Params:      schema(obj{"workflow_id": str("Workflow id"), "inputs": mapProp("Child inputs")}, "workflow_id"),
			Outputs:     []string{"run_id", "status", "vars", "steps"}}, exec: execSubWorkflow, rawSecrets: true},
		{NodeSpec: NodeSpec{Type: "fail", Title: "Fail", Category: "flow", Idempotent: true,
			Description: "Fail the step (and the run, unless handled) with a message.",
			Params:      schema(obj{"message": str("Failure message")}), Outputs: []string{}}, exec: execFail},
	}
	for _, s := range catalog {
		catalogByType[s.Type] = s
	}
}

// Catalog returns the node types with their parameter schemas, sorted by type.
func Catalog() []NodeSpec {
	out := make([]NodeSpec, 0, len(catalog))
	for _, s := range catalog {
		out = append(out, s.NodeSpec)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Type < out[j].Type })
	return out
}

func hasAny(p map[string]any, keys ...string) bool {
	for _, k := range keys {
		if v, ok := p[k]; ok && v != nil && v != "" {
			return true
		}
	}
	return false
}

func validateTarget(d *Definition, s *Step) []string {
	n := 0
	for _, k := range []string{"session_id", "device", "device_group"} {
		if hasAny(s.Params, k) {
			n++
		}
	}
	switch {
	case n == 0:
		return []string{"one of session_id, device or device_group is required"}
	case n > 1:
		return []string{"only one of session_id, device or device_group may be set"}
	}
	if s.Type == "send_expect" && !hasAny(s.Params, "text") {
		return []string{"text is required"}
	}
	return nil
}

func validateMacro(d *Definition, s *Step) []string {
	probs := validateTarget(d, s)
	switch {
	case hasAny(s.Params, "macro_id") == hasAny(s.Params, "macro"):
		probs = append(probs, "exactly one of macro_id or macro is required")
	case hasAny(s.Params, "macro"):
		b, _ := json.Marshal(s.Params["macro"])
		if _, err := parseMacroDoc(b); err != nil {
			probs = append(probs, "inline macro: "+err.Error())
		}
	}
	return probs
}

func validateConfigTarget(d *Definition, s *Step) []string {
	if !hasAny(s.Params, "device", "session_id") {
		return []string{"device or session_id is required"}
	}
	if s.Type == "config_deploy" && !hasAny(s.Params, "config_path") {
		return []string{"config_path is required"}
	}
	return nil
}

func validateTransfer(d *Definition, s *Step) []string {
	var probs []string
	if p := s.Params["protocol"]; !isTemplated(p) {
		switch pStr(s.Params, "protocol") {
		case "tftp", "ftp", "sftp", "scp":
		default:
			probs = append(probs, "protocol must be tftp, ftp, sftp or scp")
		}
	}
	if p := s.Params["direction"]; !isTemplated(p) {
		switch pStr(s.Params, "direction") {
		case "get", "put":
		default:
			probs = append(probs, "direction must be get or put")
		}
	}
	for _, k := range []string{"host", "remote_path", "local_path"} {
		if !hasAny(s.Params, k) {
			probs = append(probs, k+" is required")
		}
	}
	return probs
}

func validateDuration(d *Definition, s *Step) []string {
	v, ok := s.Params["duration"]
	if !ok {
		return []string{"duration is required"}
	}
	if isTemplated(v) {
		return nil
	}
	if _, err := pDur(s.Params, "duration", 0); err != nil {
		return []string{err.Error()}
	}
	return nil
}

func compileCond(src string) error {
	if strings.Contains(src, "${") {
		_, err := expr.CompileTemplate(src)
		return err
	}
	_, err := expr.Compile(src)
	return err
}

func validateGated(d *Definition, s *Step, lists map[string][]string) []string {
	var probs []string
	seen := map[string]string{}
	names := make([]string, 0, len(lists))
	for n := range lists {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		for _, id := range lists[name] {
			t := d.StepByID(id)
			if t == nil {
				probs = append(probs, fmt.Sprintf("branch %q lists unknown step %q", name, id))
				continue
			}
			dep := false
			for _, x := range t.DependsOn {
				dep = dep || x == s.ID
			}
			if !dep {
				probs = append(probs, fmt.Sprintf("step %q in branch %q must depend on %q", id, name, s.ID))
			}
			if other, dup := seen[id]; dup {
				probs = append(probs, fmt.Sprintf("step %q is in branches %q and %q", id, other, name))
			}
			seen[id] = name
		}
	}
	return probs
}

func validateCondition(d *Definition, s *Step) []string {
	src, ok := s.Params["expression"].(string)
	if !ok || src == "" {
		return []string{"expression is required"}
	}
	if err := compileCond(src); err != nil {
		return []string{"expression: " + err.Error()}
	}
	return validateGated(d, s, branchLists(s))
}

func validateBranch(d *Definition, s *Step) []string {
	list, ok := s.Params["branches"].([]any)
	if !ok || len(list) == 0 {
		return []string{"branches is required"}
	}
	var probs []string
	names := map[string]bool{"default": true}
	for i, b := range list {
		bm, ok := b.(map[string]any)
		if !ok {
			probs = append(probs, fmt.Sprintf("branch %d: must be an object", i))
			continue
		}
		name := expr.String(bm["name"])
		if name == "" || names[name] {
			probs = append(probs, fmt.Sprintf("branch %d: name missing, duplicate or reserved", i))
		}
		names[name] = true
		w, _ := bm["when"].(string)
		if w == "" {
			probs = append(probs, fmt.Sprintf("branch %q: when is required", name))
		} else if err := compileCond(w); err != nil {
			probs = append(probs, fmt.Sprintf("branch %q: %v", name, err))
		}
	}
	if len(probs) > 0 {
		return probs
	}
	return validateGated(d, s, branchLists(s))
}

func validateJoin(d *Definition, s *Step) []string {
	mode, n := joinParams(s)
	if len(s.DependsOn) == 0 {
		return []string{"join needs depends_on"}
	}
	switch mode {
	case "all", "any":
	case "n_of_m":
		if n < 1 || n > len(s.DependsOn) {
			return []string{fmt.Sprintf("join n must be 1..%d", len(s.DependsOn))}
		}
	default:
		return []string{"join mode must be all, any or n_of_m"}
	}
	return nil
}

func validateSetVariable(d *Definition, s *Step) []string {
	vars := pMap(s.Params, "vars")
	name := pStr(s.Params, "name")
	if len(vars) == 0 && name == "" {
		return []string{"vars or name is required"}
	}
	var probs []string
	for k := range vars {
		if !namePattern.MatchString(k) {
			probs = append(probs, fmt.Sprintf("bad variable name %q", k))
		}
	}
	if name != "" && !namePattern.MatchString(name) {
		probs = append(probs, fmt.Sprintf("bad variable name %q", name))
	}
	return probs
}
