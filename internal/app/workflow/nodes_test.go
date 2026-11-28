package workflow

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestServiceNodes(t *testing.T) {
	tools := &fakeTools{res: ToolResult{Success: true, Output: "3 packets", Data: map[string]any{"loss": 0}}}
	tr := &fakeTransfers{}
	cfgs := &fakeConfigs{deploy: ConfigDeployResult{BackupPath: "configs/b.conf", Applied: true, Verified: true, Commands: 3}}
	nt := &fakeNotifier{}
	h := newHarness(t, func(c *Config) { c.Tools = tools; c.Transfers = tr; c.Configs = cfgs; c.Notifier = nt })
	d := &Definition{ID: "svc", Name: "svc", Inputs: []Input{{Name: "pw", Type: InputSecret}, {Name: "ip", Type: InputIP, Default: "192.0.2.1"}},
		Steps: []Step{
			step("ping", "network_tool", map[string]any{"tool": "ping", "target": "${inputs.ip}", "interface": "eth1", "args": map[string]any{"count": 3}, "timeout": 5}),
			step("get", "file_transfer", map[string]any{"protocol": "scp", "direction": "get", "host": "${inputs.ip}", "port": 22,
				"username": "admin", "password": "${inputs.pw}", "remote_path": "/cfg", "local_path": "configs/x.conf", "timeout": "1m"}, "ping"),
			step("cap", "config_capture", map[string]any{"device": "fgt-a", "method": "full"}, "get"),
			step("dep", "config_deploy", map[string]any{"session_id": "s1", "device": "fgt-a", "config_path": "configs/x.conf", "verify": []any{"ping"}}, "cap"),
			step("note", "notify", map[string]any{"channel": "ops", "title": "done", "message": "deployed ${steps.dep.outputs.commands} cmds", "severity": "info"}, "dep"),
			step("pause", "delay", map[string]any{"duration": 0}, "note"),
		}}
	r := h.run(d, map[string]any{"pw": "vault:admin"})
	if r.Status != RunSucceeded {
		t.Fatalf("%s %s", r.Status, r.Error)
	}
	if tools.got[0].Target != "192.0.2.1" || tools.got[0].Interface != "eth1" || tools.got[0].Timeout != 5*time.Second {
		t.Fatalf("%+v", tools.got[0])
	}
	if tr.got[0].Password != "S3cr3t-Pa55" || tr.got[0].Port != 22 || tr.got[0].Timeout != time.Minute {
		t.Fatalf("%+v", tr.got[0])
	}
	if got := cfgs.got[0].(ConfigCaptureRequest); got.SessionID != "sess-fgt-a" || got.Method != "full" {
		t.Fatalf("%+v", got)
	}
	if got := cfgs.got[1].(ConfigDeployRequest); got.SessionID != "s1" || !got.Rollback || len(got.Verify) != 1 {
		t.Fatalf("%+v", got)
	}
	if nt.got[0].Message != "deployed 3 cmds" || nt.got[0].Channel != "ops" {
		t.Fatalf("%+v", nt.got)
	}
	if r.Steps["get"].Outputs["bytes"] != int64(42) || r.Steps["ping"].Outputs["output"] != "3 packets" {
		t.Fatalf("%v %v", r.Steps["get"].Outputs, r.Steps["ping"].Outputs)
	}
}

func TestServiceNodeFailures(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*Config)
		step Step
		want string
	}{
		{"tool unsuccessful", func(c *Config) { c.Tools = &fakeTools{res: ToolResult{Success: false}} },
			step("x", "network_tool", map[string]any{"tool": "ping"}), "did not succeed"},
		{"tool error", func(c *Config) { c.Tools = &fakeTools{err: errors.New("no route")} },
			step("x", "network_tool", map[string]any{"tool": "ping"}), "no route"},
		{"tool bad timeout", func(c *Config) { c.Tools = &fakeTools{} },
			step("x", "network_tool", map[string]any{"tool": "ping", "timeout": "${'zz'}"}), "duration"},
		{"no tools", func(c *Config) { c.Tools = nil }, step("x", "network_tool", map[string]any{"tool": "ping"}), "not configured"},
		{"transfer error", func(c *Config) { c.Transfers = &fakeTransfers{err: errors.New("timeout")} },
			step("x", "file_transfer", map[string]any{"protocol": "tftp", "direction": "put", "host": "h", "remote_path": "r", "local_path": "l"}), "timeout"},
		{"transfer bad port", func(c *Config) { c.Transfers = &fakeTransfers{} },
			step("x", "file_transfer", map[string]any{"protocol": "tftp", "direction": "put", "host": "h", "remote_path": "r", "local_path": "l", "port": "x"}), "integer"},
		{"transfer bad timeout", func(c *Config) { c.Transfers = &fakeTransfers{} },
			step("x", "file_transfer", map[string]any{"protocol": "tftp", "direction": "put", "host": "h", "remote_path": "r", "local_path": "l", "timeout": "${'q'}"}), "duration"},
		{"no transfers", nil,
			step("x", "file_transfer", map[string]any{"protocol": "tftp", "direction": "put", "host": "h", "remote_path": "r", "local_path": "l"}), "not configured"},
		{"capture error", func(c *Config) { c.Configs = &fakeConfigs{captureErr: errors.New("prompt lost")} },
			step("x", "config_capture", map[string]any{"session_id": "s"}), "prompt lost"},
		{"no configs", nil, step("x", "config_capture", map[string]any{"session_id": "s"}), "not configured"},
		{"no configs deploy", nil, step("x", "config_deploy", map[string]any{"session_id": "s", "config_path": "c"}), "not configured"},
		{"deploy rolled back", func(c *Config) { c.Configs = &fakeConfigs{deploy: ConfigDeployResult{Applied: true, RolledBack: true}} },
			step("x", "config_deploy", map[string]any{"device": "fgt-a", "config_path": "c"}), "rolled back"},
		{"deploy error", func(c *Config) { c.Configs = &fakeConfigs{deployErr: errors.New("lock held")} },
			step("x", "config_deploy", map[string]any{"device": "fgt-a", "config_path": "c"}), "lock held"},
		{"deploy session error", func(c *Config) {
			c.Configs = &fakeConfigs{}
			d := newDevices()
			d.err = errors.New("adapter gone")
			c.Devices = d
		}, step("x", "config_deploy", map[string]any{"device": "fgt-a", "config_path": "c"}), "adapter gone"},
		{"config target missing", func(c *Config) { c.Configs = &fakeConfigs{} },
			step("x", "config_capture", map[string]any{"device": "${''}"}), "required"},
		{"notify error", func(c *Config) { c.Notifier = &fakeNotifier{err: errors.New("503")} },
			step("x", "notify", map[string]any{"message": "m"}), "503"},
		{"no notifier", nil, step("x", "notify", map[string]any{"message": "m"}), "not configured"},
		{"script error", nil, step("x", "script", map[string]any{"script_id": "err"}), "exec failed"},
		{"script bad timeout", nil, step("x", "script", map[string]any{"script_id": "a", "timeout": "${'x'}"}), "duration"},
		{"no scripts", func(c *Config) { c.Scripts = nil }, step("x", "script", map[string]any{"script_id": "a"}), "not configured"},
		{"wait bad", nil, step("x", "wait", map[string]any{"duration": "${'nope'}"}), "duration"},
		{"fail default", nil, step("x", "fail", nil), "fail step"},
		{"approval bad timeout", nil, step("x", "approval", map[string]any{"message": "m", "timeout": "${'q'}"}), "duration"},
		{"send_expect bad timeout", nil, step("x", "send_expect", map[string]any{"session_id": "s", "text": "t", "timeout": "${'q'}"}), "duration"},
		{"send_expect no broker", func(c *Config) { c.Broker = nil }, step("x", "send_expect", map[string]any{"session_id": "s", "text": "t"}), "not configured"},
		{"send_expect no target", nil, step("x", "send_expect", map[string]any{"session_id": "${''}", "text": "t"}), "required"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, c.mod)
			h.scripts.on("err", func(ctx context.Context, req ScriptRequest, n int) (ScriptResult, error) {
				return ScriptResult{}, errors.New("exec failed")
			})
			r := h.run(def(c.step), nil)
			if r.Status != RunFailed || !strings.Contains(r.Steps["x"].Error, c.want) {
				t.Fatalf("%s: %q", r.Status, r.Steps["x"].Error)
			}
		})
	}
	// config capture via device without a resolver: config manager resolves it
	cfgs := &fakeConfigs{}
	h := newHarness(t, func(c *Config) { c.Configs = cfgs; c.Devices = nil })
	if r := h.run(def(step("x", "config_capture", map[string]any{"device": "fgt-a"})), nil); r.Status != RunSucceeded {
		t.Fatal(r.Steps["x"].Error)
	}
	if got := cfgs.got[0].(ConfigCaptureRequest); got.DeviceID != "fgt-a" || got.SessionID != "" {
		t.Fatalf("%+v", got)
	}
}

func TestSubWorkflow(t *testing.T) {
	child := &Definition{ID: "child", Name: "child", Inputs: []Input{{Name: "host", Type: InputText, Required: true}, {Name: "pw", Type: InputSecret}},
		Steps: []Step{step("s", "script", map[string]any{"script_id": "child-script", "args": map[string]any{"h": "${inputs.host}", "pw": "${inputs.pw}"}}),
			step("v", "set_variable", map[string]any{"name": "result", "value": "${steps.s.outputs.stdout}"}, "s")}}
	failing := &Definition{ID: "failing", Name: "f", Steps: []Step{step("f", "fail", map[string]any{"message": "nope"})}}
	loop := &Definition{ID: "loop", Name: "loop", Steps: []Step{step("again", "sub_workflow", map[string]any{"workflow_id": "loop"})}}
	slow := &Definition{ID: "slow", Name: "slow", Steps: []Step{step("w", "wait", map[string]any{"duration": "1h"})}}
	defs := fakeDefs{"child": child, "failing": failing, "loop": loop, "slow": slow}
	h := newHarness(t, func(c *Config) { c.Definitions = defs })
	parent := &Definition{ID: "parent", Name: "parent", Inputs: []Input{{Name: "pw", Type: InputSecret}},
		Steps: []Step{step("sub", "sub_workflow", map[string]any{"workflow_id": "child", "inputs": map[string]any{"host": "192.0.2.9", "pw": "${inputs.pw}"}}),
			step("use", "script", map[string]any{"script_id": "use", "args": map[string]any{"r": "${steps.sub.outputs.vars.result}"}}, "sub")}}
	r := h.run(parent, map[string]any{"pw": "vault:admin"})
	if r.Status != RunSucceeded {
		t.Fatalf("%s %s", r.Status, r.Error)
	}
	childID := r.Steps["sub"].ChildRunID
	cr, err := h.e.Get(context.Background(), childID)
	if err != nil || cr.Status != RunSucceeded || cr.Trigger.ParentRunID != r.ID || cr.Inputs["pw"] != "vault:admin" {
		t.Fatalf("%v %+v", err, cr)
	}
	if h.scripts.calls[0].Args["pw"] != "S3cr3t-Pa55" || h.scripts.calls[1].Args["r"] != "ok child-script" {
		t.Fatalf("%v %v", h.scripts.calls[0].Args, h.scripts.calls[1].Args)
	}
	for _, c := range []struct {
		id, want string
	}{{"failing", "nope"}, {"loop", "cycle"}, {"missing", "no workflow"}} {
		r := h.run(def(step("sub", "sub_workflow", map[string]any{"workflow_id": c.id})), nil)
		if r.Status != RunFailed || !strings.Contains(r.Steps["sub"].Error, c.want) {
			t.Fatalf("%s: %s", c.id, r.Steps["sub"].Error)
		}
	}
	// bad child inputs
	r = h.run(def(step("sub", "sub_workflow", map[string]any{"workflow_id": "child"})), nil)
	if !strings.Contains(r.Steps["sub"].Error, "required") {
		t.Fatal(r.Steps["sub"].Error)
	}
	// depth limit: a chain of distinct workflows deeper than the limit
	chain := fakeDefs{}
	for i := 0; i <= maxSubflowDepth+1; i++ {
		id := "d" + string(rune('a'+i))
		next := "d" + string(rune('a'+i+1))
		chain[id] = &Definition{ID: id, Name: id, Steps: []Step{step("s", "sub_workflow", map[string]any{"workflow_id": next})}}
	}
	h2 := newHarness(t, func(c *Config) { c.Definitions = chain })
	r = h2.run(chain["da"], nil)
	if r.Status != RunFailed || !strings.Contains(r.Error, "nesting") {
		t.Fatal(r.Error)
	}
	// cancelling the parent cancels the child
	r = h.start(def(step("sub", "sub_workflow", map[string]any{"workflow_id": "slow"})), nil)
	w := h.waitFor(r.ID, func(r *Run) bool { return r.Steps["sub"].ChildRunID != "" })
	h.waitFor(w.Steps["sub"].ChildRunID, func(r *Run) bool { return r.Steps["w"].Status == StepRunning })
	_ = h.e.Cancel(context.Background(), r.ID)
	if fr := h.wait(r.ID); fr.Status != RunCancelled {
		t.Fatal(fr.Status)
	}
	if cr := h.waitFor(w.Steps["sub"].ChildRunID, func(r *Run) bool { return r.Status.Terminal() }); cr.Status != RunCancelled {
		t.Fatal(cr.Status)
	}
	h3 := newHarness(t, nil)
	if r := h3.run(def(step("sub", "sub_workflow", map[string]any{"workflow_id": "x"})), nil); r.Steps["sub"].ErrorCode != "unavailable" {
		t.Fatal(r.Steps["sub"].Error)
	}
}

func TestParamHelpers(t *testing.T) {
	p := map[string]any{"s": "x", "i": int64(3), "ii": 4, "f": 2.0, "ff": 2.5, "is": " 7 ", "bad": []any{}, "b": "true", "d": "2s",
		"dn": int64(3), "neg": "-1s", "negn": -1.0, "l": []any{"a", 1}, "ls": []string{"z"}, "one": "only", "empty": "", "m": map[string]any{"k": 1}}
	if pStr(p, "s") != "x" || pStr(p, "nope") != "" || pStr(p, "i") != "3" {
		t.Fatal("pStr")
	}
	for k, want := range map[string]int{"i": 3, "ii": 4, "f": 2, "is": 7, "nope": 9} {
		if v, err := pInt(p, k, 9); err != nil || v != want {
			t.Fatalf("%s: %d %v", k, v, err)
		}
	}
	for _, k := range []string{"ff", "bad", "s"} {
		if _, err := pInt(p, k, 0); err == nil {
			t.Fatalf("%s should fail", k)
		}
	}
	if !pBool(p, "b", false) || pBool(p, "nope", false) || !pBool(p, "empty", true) {
		t.Fatal("pBool")
	}
	if d, _ := pDur(p, "d", 0); d != 2*time.Second {
		t.Fatal(d)
	}
	if d, _ := pDur(p, "dn", 0); d != 3*time.Second {
		t.Fatal(d)
	}
	if d, _ := pDur(p, "nope", time.Hour); d != time.Hour {
		t.Fatal(d)
	}
	for _, k := range []string{"neg", "negn", "bad", "s"} {
		if _, err := pDur(p, k, 0); err == nil {
			t.Fatalf("%s should fail", k)
		}
	}
	if len(pStrList(p, "l")) != 2 || pStrList(p, "ls")[0] != "z" || pStrList(p, "one")[0] != "only" || pStrList(p, "empty") != nil || pStrList(p, "i") != nil {
		t.Fatal("pStrList")
	}
	if pMap(p, "m")["k"] != 1 || pMap(p, "s") != nil {
		t.Fatal("pMap")
	}
	if !isTemplated("${x}") || isTemplated("x") || isTemplated(1) {
		t.Fatal("isTemplated")
	}
	if stringVars(nil) != nil || stringVars(map[string]any{"a": 1})["a"] != "1" {
		t.Fatal("stringVars")
	}
}

func TestErrorClassification(t *testing.T) {
	perm := []error{
		Permanent(errors.New("x")),
		&ValidationError{},
		&contracts.Error{Code: contracts.ErrRiskBlocked},
		&contracts.Error{Code: contracts.ErrNotFound},
		errApprovalDenied,
	}
	for _, e := range perm {
		if !isPermanent(e) {
			t.Fatalf("%v should be permanent", e)
		}
	}
	for _, e := range []error{errors.New("x"), &contracts.Error{Code: contracts.ErrUnavailable}, &contracts.Error{Code: contracts.ErrTXDenied}} {
		if isPermanent(e) {
			t.Fatalf("%v should be retryable", e)
		}
	}
	if Permanent(nil) != nil {
		t.Fatal("nil")
	}
	if errorCode(errors.New("x")) != "failed" || errorCode(errApprovalDenied) != "approval_denied" {
		t.Fatal("codes")
	}
	pe := Permanent(errors.New("inner"))
	if pe.Error() != "inner" || errors.Unwrap(pe).Error() != "inner" {
		t.Fatal("permanent wrap")
	}
}

func TestSecretTokens(t *testing.T) {
	s := "a " + secretToken("r1") + " b " + secretToken("r2")
	out, err := replaceTokens(s, func(ref string) (string, error) { return "<" + ref + ">", nil })
	if err != nil || out != "a <r1> b <r2>" {
		t.Fatal(out, err)
	}
	if _, err := replaceTokens(s, func(string) (string, error) { return "", errors.New("x") }); err == nil {
		t.Fatal("err")
	}
	broken := "a " + tokenPrefix + "no-end"
	if out, _ := replaceTokens(broken, func(string) (string, error) { return "", nil }); out != broken {
		t.Fatal(out)
	}
	if got := secretsToRefs([]any{map[string]any{"k": secretToken("r")}, 1}); got.([]any)[0].(map[string]any)["k"] != "r" {
		t.Fatal(got)
	}
	if maskTokens([]any{secretToken("r")}).([]any)[0] != "<secret:r>" {
		t.Fatal("mask")
	}
	v := scrubValue(map[string]any{"a": []any{"pw", nil}, "b": []string{"pw"}, "c": map[string]string{"k": "pw"}, "n": 1}, []string{"pw"})
	m := v.(map[string]any)
	if m["a"].([]any)[0] != "***" || m["b"].([]any)[0] != "***" || m["c"].(map[string]any)["k"] != "***" || m["n"] != 1 {
		t.Fatal(m)
	}
	if scrubTokens(nil) != nil {
		t.Fatal("nil")
	}
}

func TestRetryDelay(t *testing.T) {
	var nilR *Retry
	if nilR.delay(3) != 0 {
		t.Fatal("nil")
	}
	r := &Retry{Backoff: contracts.Duration(time.Second), Factor: 3, MaxBackoff: contracts.Duration(5 * time.Second)}
	for att, want := range map[int]time.Duration{2: time.Second, 3: 3 * time.Second, 4: 5 * time.Second, 9: 5 * time.Second} {
		if got := r.delay(att); got != want {
			t.Fatalf("attempt %d: %v", att, got)
		}
	}
	c := &Retry{Backoff: contracts.Duration(time.Second)}
	if c.delay(5) != time.Second {
		t.Fatal("constant")
	}
}
