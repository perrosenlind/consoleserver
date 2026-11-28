package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/macro"
)

func TestDryRunImpact(t *testing.T) {
	lib := fakeMacros{"reboot": {ID: "reboot", Vendor: "fortinet", Vars: map[string]string{"cmd": "execute reboot"}, Steps: []macro.Step{
		{Op: macro.OpSend, Text: "${vars.cmd}"},
		{Op: macro.OpExpectAny, Cases: []macro.Case{{Pattern: "(y/n)", Action: macro.ActionSend, Send: "y"}}},
		{Op: macro.OpSend, Text: "set password ${vars.pw}", Secret: true},
	}}}
	cfgs := &fakeConfigs{preview: ConfigPreview{Commands: []string{"config system interface", "execute factoryreset"}}}
	child := &Definition{ID: "child", Name: "child", Inputs: []Input{{Name: "dev", Type: InputDevice}},
		Steps: []Step{step("c1", "send_expect", map[string]any{"device": "${inputs.dev}", "text": "diag debug"}),
			step("c2", "network_tool", map[string]any{"tool": "ping", "interface": "eth0"})}}
	h := newHarness(t, func(c *Config) {
		c.Macros = lib
		c.Configs = cfgs
		c.Definitions = fakeDefs{"child": child}
	})
	d := &Definition{ID: "wf", Name: "impact",
		Inputs: []Input{{Name: "dev", Type: InputDevice, Required: true}, {Name: "iface", Type: InputInterface, Default: "port1"},
			{Name: "pw", Type: InputSecret}, {Name: "file", Type: InputFile}},
		Steps: []Step{
			step("cap", "config_capture", map[string]any{"device": "${inputs.dev}"}),
			step("rb", "macro", map[string]any{"macro_id": "reboot", "device_group": "lab", "vars": map[string]any{"pw": "${inputs.pw}"}}, "cap"),
			step("cmd", "send_expect", map[string]any{"device": "${inputs.dev}", "text": "show ${steps.cap.outputs.path}"}, "cap"),
			step("sw", "send_expect", map[string]any{"device": "sw-1", "text": "execute factoryreset"}),
			step("dep", "config_deploy", map[string]any{"device": "${inputs.dev}", "config_path": "${inputs.file}"}, "rb"),
			step("xfer", "file_transfer", map[string]any{"protocol": "tftp", "direction": "get", "host": "198.51.100.7", "remote_path": "r",
				"local_path": "firmware/x.bin", "interface": "${inputs.iface}", "password": "${inputs.pw}"}),
			step("up", "file_transfer", map[string]any{"protocol": "scp", "direction": "put", "host": "h", "remote_path": "r", "local_path": "${inputs.file}"}),
			step("sc", "script", map[string]any{"script_id": "s1"}),
			step("nt", "notify", map[string]any{"channel": "ops", "message": "m"}),
			step("ap", "approval", map[string]any{"message": "m"}),
			step("sv", "set_variable", map[string]any{"name": "target", "value": "198.51.100.1"}),
			step("pt", "network_tool", map[string]any{"tool": "ping", "target": "${vars.target}"}, "sv"),
			step("sub", "sub_workflow", map[string]any{"workflow_id": "child", "inputs": map[string]any{"dev": "fgt-b", "x": "${steps.cap.outputs.path}"}}),
		}}
	d.Steps[11].Condition = "vars.target == '0.0.0.0'"
	imp, err := h.e.DryRun(context.Background(), d, map[string]any{"dev": "fgt-a", "pw": "vault:admin", "file": "configs/new.conf", "bogus": 1})
	if err != nil {
		t.Fatal(err)
	}
	// No side effects at all.
	if len(h.broker.Sent()) != 0 || len(h.broker.Attaches()) != 0 || h.devices.sessionCalls() != 0 || h.scripts.n("s1") != 0 ||
		len(cfgs.got) != 0 || h.gate.nreq() != 0 {
		t.Fatal("dry run caused side effects")
	}
	runs, _ := h.e.List(context.Background(), RunFilter{})
	if len(runs) != 0 {
		t.Fatal("dry run created a run")
	}
	b, _ := json.Marshal(imp)
	if strings.Contains(string(b), "S3cr3t") {
		t.Fatal("secret plaintext in impact")
	}
	if !imp.Destructive {
		t.Fatal("should be destructive")
	}
	find := func(stepID, text string) *CommandImpact {
		for i, c := range imp.Commands {
			if c.StepID == stepID && c.Text == text {
				return &imp.Commands[i]
			}
		}
		return nil
	}
	if c := find("rb", "execute reboot"); c == nil || !c.Destructive || c.Blocked || len(c.Risk) != 1 {
		t.Fatalf("reboot: %+v", imp.Commands)
	}
	if find("rb", "y") == nil || find("rb", "***") == nil {
		t.Fatalf("macro commands %+v", imp.Commands)
	}
	if c := find("cmd", "show ${steps.cap.outputs.path}"); c == nil || !c.Unresolved {
		t.Fatalf("unresolved %+v", imp.Commands)
	}
	if c := find("sw", "execute factoryreset"); c == nil || !c.Blocked {
		t.Fatal("blocked")
	}
	if c := find("dep", "execute factoryreset"); c == nil || !c.Blocked {
		t.Fatal("deploy preview commands")
	}
	if c := find("sub/c1", "diag debug"); c == nil || c.Destructive != true || c.Target != "fgt-b" {
		t.Fatalf("sub workflow: %+v", c)
	}
	var sawGroup, sawUnresolvedStep bool
	for _, term := range imp.Terminals {
		if term.StepID == "rb" && term.Group == "lab" && term.Vendor == "fortinet" {
			sawGroup = true
		}
	}
	for _, s := range imp.Steps {
		if s.ID == "cmd" && len(s.Unresolved) == 1 && s.Unresolved[0] == "steps.cap.outputs.path" {
			sawUnresolvedStep = true
		}
		if s.ID == "xfer" && s.Params["password"] != "<secret:vault:admin>" {
			t.Fatalf("secret display %v", s.Params["password"])
		}
		if s.ID == "pt" && (!s.WillSkip || s.Params["target"] != "198.51.100.1") {
			t.Fatalf("set_variable propagation / condition: %+v", s)
		}
		if s.ID == "dep" && !s.Destructive {
			t.Fatal("deploy destructive")
		}
	}
	if !sawGroup || !sawUnresolvedStep {
		t.Fatalf("terminals %+v", imp.Terminals)
	}
	wantFiles := map[string]string{"firmware/x.bin": "write", "configs/new.conf": "read"}
	for path, acc := range wantFiles {
		ok := false
		for _, f := range imp.Files {
			ok = ok || (f.Path == path && f.Access == acc)
		}
		if !ok {
			t.Fatalf("file %s %s missing in %+v", path, acc, imp.Files)
		}
	}
	ifaces := map[string]bool{}
	for _, i := range imp.Interfaces {
		ifaces[i.StepID+":"+i.Name] = true
	}
	if !ifaces["xfer:port1"] || !ifaces["sub/c2:eth0"] {
		t.Fatalf("%+v", imp.Interfaces)
	}
	kinds := map[string]bool{}
	for _, s := range imp.Services {
		kinds[s.Kind] = true
	}
	for _, k := range []string{"config", "file_transfer", "script", "notify", "approval", "sub_workflow", "network_tool"} {
		if !kinds[k] {
			t.Fatalf("service %s missing: %+v", k, imp.Services)
		}
	}
	joined := strings.Join(imp.Warnings, "\n")
	for _, w := range []string{"unknown input \"bogus\"", "cannot be previewed", "would be blocked"} {
		if !strings.Contains(joined, w) {
			t.Fatalf("warning %q missing:\n%s", w, joined)
		}
	}
}

func TestDryRunEdgeCases(t *testing.T) {
	h := newHarness(t, func(c *Config) { c.Devices = nil; c.Risk = nil })
	if _, err := h.e.DryRun(context.Background(), nil, nil); err == nil {
		t.Fatal("nil def")
	}
	if _, err := h.e.DryRun(context.Background(), &Definition{}, nil); err == nil {
		t.Fatal("invalid def")
	}
	d := &Definition{ID: "wf", Name: "e", Inputs: []Input{{Name: "n", Type: InputInteger}},
		Steps: []Step{
			step("g", "send_expect", map[string]any{"device_group": "lab", "text": "x"}),
			step("s", "send_expect", map[string]any{"session_id": "${steps.g.outputs.session_id}", "text": "y"}, "g"),
			step("m", "macro", map[string]any{"macro_id": "${steps.g.outputs.status}", "session_id": "s1"}, "g"),
			step("m2", "macro", map[string]any{"macro_id": "x", "session_id": "s1"}),
			step("dep", "config_deploy", map[string]any{"session_id": "s1", "config_path": "c"}),
			step("sub", "sub_workflow", map[string]any{"workflow_id": "${steps.g.outputs.status}"}, "g"),
			step("sub2", "sub_workflow", map[string]any{"workflow_id": "x"}),
			step("im", "macro", map[string]any{"macro": map[string]any{"id": "i", "steps": []any{map[string]any{"op": "send", "text": "${vars.a}"}}},
				"device": "${steps.g.outputs.device}"}, "g"),
		}}
	imp, err := h.e.DryRun(context.Background(), d, map[string]any{"n": "x"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(imp.Warnings, "\n")
	for _, w := range []string{`input "n"`, "unresolved", "no macro library", "not previewed"} {
		if !strings.Contains(joined, w) {
			t.Fatalf("missing warning %q in\n%s", w, joined)
		}
	}
	var groupUnres, devUnres bool
	for _, term := range imp.Terminals {
		groupUnres = groupUnres || (term.Group == "lab" && term.Unresolved)
		devUnres = devUnres || (term.StepID == "im" && term.Unresolved)
	}
	if !groupUnres || !devUnres {
		t.Fatalf("%+v", imp.Terminals)
	}
	var inlineCmd bool
	for _, c := range imp.Commands {
		inlineCmd = inlineCmd || (c.StepID == "im" && c.Unresolved)
	}
	if !inlineCmd {
		t.Fatalf("%+v", imp.Commands)
	}

	// Errors from dependencies become warnings.
	cfgs := &fakeConfigs{previewErr: errors.New("no diff")}
	loop := &Definition{ID: "loop", Name: "loop", Steps: []Step{step("s", "sub_workflow", map[string]any{"workflow_id": "loop"})}}
	bad := &Definition{ID: "bad", Name: "bad"}
	h2 := newHarness(t, func(c *Config) {
		c.Configs = cfgs
		c.Macros = fakeMacros{}
		c.Definitions = fakeDefs{"loop": loop, "bad": bad}
	})
	d2 := def(
		step("dep", "config_deploy", map[string]any{"device": "fgt-a", "config_path": "c"}),
		step("mm", "macro", map[string]any{"macro_id": "missing", "device": "nope"}),
		step("gg", "send_expect", map[string]any{"device_group": "nope", "text": "x"}),
		step("sub", "sub_workflow", map[string]any{"workflow_id": "loop"}),
		step("sub2", "sub_workflow", map[string]any{"workflow_id": "missing"}),
		step("sub3", "sub_workflow", map[string]any{"workflow_id": "bad"}),
	)
	imp, err = h2.e.DryRun(context.Background(), d2, nil)
	if err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(imp.Warnings, "\n")
	for _, w := range []string{"preview: no diff", "no macro missing", `device "nope"`, `group "nope"`, "cycle", "no workflow missing", "invalid workflow"} {
		if !strings.Contains(joined, w) {
			t.Fatalf("missing warning %q in\n%s", w, joined)
		}
	}
	// vendor mismatch warning
	h3 := newHarness(t, func(c *Config) {
		c.Macros = fakeMacros{"f": {ID: "f", Vendor: "fortinet", Steps: []macro.Step{{Op: macro.OpSend, Text: "x"}}}}
	})
	imp, _ = h3.e.DryRun(context.Background(), def(step("m", "macro", map[string]any{"macro_id": "f", "device": "sw-1"})), nil)
	if !strings.Contains(strings.Join(imp.Warnings, "\n"), "vendor") {
		t.Fatal(imp.Warnings)
	}
	// nesting limit
	chain := fakeDefs{}
	for i := 0; i <= maxSubflowDepth+1; i++ {
		id := "d" + string(rune('a'+i))
		chain[id] = &Definition{ID: id, Name: id, Steps: []Step{step("s", "sub_workflow", map[string]any{"workflow_id": "d" + string(rune('a'+i+1))})}}
	}
	h4 := newHarness(t, func(c *Config) { c.Definitions = chain })
	imp, _ = h4.e.DryRun(context.Background(), chain["da"], nil)
	if !strings.Contains(strings.Join(imp.Warnings, "\n"), "too deep") {
		t.Fatal(imp.Warnings)
	}
}

func TestRenderLenient(t *testing.T) {
	env := buildEnv(&Run{Inputs: map[string]any{"a": "x"}, Steps: map[string]*StepState{}})
	out, unres := renderLenient(map[string]any{"a": "${inputs.a}", "b": []any{"${steps.q.outputs.z}", 1}, "c": "plain", "d": "${("}, env, false)
	if out["a"] != "x" || out["b"].([]any)[0] != "${steps.q.outputs.z}" || out["c"] != "plain" || len(unres) != 1 {
		t.Fatalf("%v %v", out, unres)
	}
	if out, _ := renderLenient(nil, env, false); len(out) != 0 {
		t.Fatal(out)
	}
	if anyVars(map[string]string{"a": "1"}, map[string]any{"b": 2, "c": "${x}"})["b"] != "2" {
		t.Fatal("anyVars")
	}
}
