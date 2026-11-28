package workflow

import (
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func fp(f float64) *float64 { return &f }

func TestParseYAMLAndJSON(t *testing.T) {
	y := `
id: mgmt-check
name: Extract mgmt IP, ping, ssh
inputs:
  - {name: device, type: device, required: true}
  - {name: count, type: integer, default: 3}
steps:
  - id: extract
    type: send_expect
    params: {device: "${inputs.device}", text: "get system interface", expect: "ip (\\S+)"}
    outputs: {ip: "${capture(result.match, 'ip (\\\\S+)')}"}
    retry: {max: 2, backoff: 5s}
  - id: ping
    type: network_tool
    depends_on: [extract]
    params: {tool: ping, target: "${steps.extract.outputs.ip}", args: {count: "${inputs.count}"}}
    on_failure: goto
    goto: alert
  - id: alert
    type: notify
    params: {message: "unreachable"}
`
	d, err := Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	if d.Inputs[1].Default != int64(3) || d.Steps[0].Retry.Max != 2 || d.Steps[1].Goto != "alert" {
		t.Fatalf("%+v", d)
	}
	b, _ := json.Marshal(d)
	d2, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(d.Steps[1].Params, d2.Steps[1].Params) {
		t.Fatalf("round trip %v %v", d.Steps[1].Params, d2.Steps[1].Params)
	}
	if _, err := Parse([]byte(`{"name":"x","steps":[],"bogus":1}`)); err == nil {
		t.Fatal("unknown field")
	}
	if _, err := Parse([]byte(`{"name":"x","steps":[]}`)); err == nil {
		t.Fatal("no steps")
	}
	order, err := d.TopoOrder()
	if err != nil || !reflect.DeepEqual(order, []string{"extract", "ping", "alert"}) {
		t.Fatal(order, err)
	}
}

func TestValidate(t *testing.T) {
	ok := script("a")
	many := make([]Step, MaxSteps+1)
	for i := range many {
		many[i] = script("s" + strings.Repeat("x", i%3) + string(rune('a'+i%26)) + string(rune('a'+i/26)))
	}
	inputs := make([]Input, MaxInputs+1)
	for i := range inputs {
		inputs[i] = Input{Name: "i" + string(rune('a'+i%26)) + string(rune('a'+i/26)), Type: InputText}
	}
	withStep := func(mut func(s *Step)) *Definition {
		s := script("b", "a")
		mut(&s)
		return def(ok, s)
	}
	cases := []struct {
		name string
		d    *Definition
		want string
	}{
		{"bad id", &Definition{ID: "1x", Steps: []Step{ok}}, "bad workflow id"},
		{"no steps", &Definition{}, "no steps"},
		{"too many steps", &Definition{Steps: many}, "more than"},
		{"too many inputs", &Definition{Inputs: inputs, Steps: []Step{ok}}, "more than 64 inputs"},
		{"concurrency", &Definition{Concurrency: 99, Steps: []Step{ok}}, "concurrency"},
		{"timeout", &Definition{Timeout: -1, Steps: []Step{ok}}, "negative timeout"},
		{"input name", &Definition{Inputs: []Input{{Name: "1", Type: InputText}}, Steps: []Step{ok}}, "bad name"},
		{"input dup", &Definition{Inputs: []Input{{Name: "a", Type: InputText}, {Name: "a", Type: InputText}}, Steps: []Step{ok}}, "duplicate"},
		{"input type", &Definition{Inputs: []Input{{Name: "a", Type: "float"}}, Steps: []Step{ok}}, "unknown type"},
		{"input pattern", &Definition{Inputs: []Input{{Name: "a", Type: InputText, Pattern: "("}}, Steps: []Step{ok}}, "bad pattern"},
		{"secret default", &Definition{Inputs: []Input{{Name: "a", Type: InputSecret, Default: "x"}}, Steps: []Step{ok}}, "secrets cannot"},
		{"bad default", &Definition{Inputs: []Input{{Name: "a", Type: InputInteger, Default: "x"}}, Steps: []Step{ok}}, "default"},
		{"var name", &Definition{Vars: map[string]any{"1": 1}, Steps: []Step{ok}}, "var"},
		{"step id", def(script("1")), "bad id"},
		{"dup id", def(ok, ok), "duplicate id"},
		{"unknown type", def(step("a", "teleport", nil)), "unknown type"},
		{"unknown dep", def(script("a", "zz")), "unknown step"},
		{"self dep", def(script("a", "a")), "itself"},
		{"dup dep", withStep(func(s *Step) { s.DependsOn = []string{"a", "a"} }), "duplicate dependency"},
		{"handler deps", def(Step{ID: "a", Type: "script", Params: map[string]any{"script_id": "x"}, OnFailure: "goto", Goto: "h"}, script("h", "a")), "failure handler"},
		{"neg timeout", withStep(func(s *Step) { s.Timeout = -1 }), "negative timeout"},
		{"retry", withStep(func(s *Step) { s.Retry = &Retry{Max: 99} }), "retry"},
		{"goto no on_failure", withStep(func(s *Step) { s.Goto = "a" }), "goto set"},
		{"goto unknown", withStep(func(s *Step) { s.OnFailure, s.Goto = "goto", "zz" }), "goto unknown"},
		{"goto self", withStep(func(s *Step) { s.OnFailure, s.Goto, s.DependsOn = "goto", "b", nil }), "goto itself"},
		{"on_failure", withStep(func(s *Step) { s.OnFailure = "explode" }), "bad on_failure"},
		{"params tmpl", withStep(func(s *Step) { s.Params["x"] = "${" }), "params"},
		{"condition tmpl", withStep(func(s *Step) { s.Condition = "${" }), "condition"},
		{"condition expr", withStep(func(s *Step) { s.Condition = "1 +" }), "condition"},
		{"output name", withStep(func(s *Step) { s.Outputs = map[string]string{"1": "x"} }), "bad name"},
		{"output tmpl", withStep(func(s *Step) { s.Outputs = map[string]string{"o": "${"} }), "output"},
		{"ref unknown step", withStep(func(s *Step) { s.Params["x"] = "${steps.zz.outputs.a}" }), "unknown step"},
		{"ref unknown input", withStep(func(s *Step) { s.Condition = "inputs.zz" }), "unknown input"},
		{"ref unknown root", withStep(func(s *Step) { s.Outputs = map[string]string{"o": "${env.HOME}"} }), "unknown reference root"},
		{"cycle", def(script("a", "b"), script("b", "a")), "cycle"},
		{"target missing", def(step("a", "send_expect", map[string]any{"text": "x"})), "required"},
		{"target multiple", def(step("a", "send_expect", map[string]any{"text": "x", "device": "d", "session_id": "s"})), "only one"},
		{"send_expect text", def(step("a", "send_expect", map[string]any{"device": "d"})), "text is required"},
		{"macro neither", def(step("a", "macro", map[string]any{"device": "d"})), "exactly one"},
		{"macro inline bad", def(step("a", "macro", map[string]any{"device": "d", "macro": map[string]any{"steps": []any{}}})), "inline macro"},
		{"config target", def(step("a", "config_capture", nil)), "device or session_id"},
		{"deploy path", def(step("a", "config_deploy", map[string]any{"device": "d"})), "config_path"},
		{"transfer", def(step("a", "file_transfer", map[string]any{"protocol": "http", "direction": "sideways"})), "protocol must be"},
		{"wait missing", def(step("a", "wait", nil)), "duration is required"},
		{"wait bad", def(step("a", "wait", map[string]any{"duration": "soon"})), "bad duration"},
		{"condition missing", def(step("a", "condition", nil)), "expression is required"},
		{"condition bad", def(step("a", "condition", map[string]any{"expression": "1 +"})), "expression"},
		{"condition unknown then", def(step("a", "condition", map[string]any{"expression": "true", "then": []any{"zz"}})), "unknown step"},
		{"condition not dependent", def(step("a", "condition", map[string]any{"expression": "true", "then": []any{"b"}}), script("b")), "must depend"},
		{"condition dup branch", def(step("a", "condition", map[string]any{"expression": "true", "then": []any{"b"}, "else": []any{"b"}}), script("b", "a")), "is in branches"},
		{"branch missing", def(step("a", "branch", nil)), "branches is required"},
		{"branch not object", def(step("a", "branch", map[string]any{"branches": []any{"x"}})), "must be an object"},
		{"branch name", def(step("a", "branch", map[string]any{"branches": []any{map[string]any{"name": "default", "when": "true"}}})), "reserved"},
		{"branch when", def(step("a", "branch", map[string]any{"branches": []any{map[string]any{"name": "x"}}})), "when is required"},
		{"branch when bad", def(step("a", "branch", map[string]any{"branches": []any{map[string]any{"name": "x", "when": "1 +"}}})), "branch"},
		{"join deps", def(step("a", "join", nil)), "needs depends_on"},
		{"join mode", def(ok, step("j", "join", map[string]any{"mode": "most"}, "a")), "mode must be"},
		{"join n", def(ok, step("j", "join", map[string]any{"mode": "n_of_m", "n": 5}, "a")), "join n"},
		{"setvar empty", def(step("a", "set_variable", nil)), "vars or name"},
		{"setvar names", def(step("a", "set_variable", map[string]any{"vars": map[string]any{"1": 1}, "name": "2"})), "bad variable name"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.d.Validate()
			var ve *ValidationError
			if !errors.As(err, &ve) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
	good := def(ok, step("tr", "file_transfer", map[string]any{"protocol": "${'tftp'}", "direction": "${'get'}", "host": "h", "remote_path": "r", "local_path": "l"}),
		step("w", "wait", map[string]any{"duration": "${'1s'}"}), step("c", "condition", map[string]any{"expression": "${true}"}))
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	if def(ok).StepByID("zz") != nil {
		t.Fatal("StepByID")
	}
}

func TestCoerceInputs(t *testing.T) {
	cases := []struct {
		in   Input
		v    any
		want any
		err  bool
	}{
		{Input{Type: InputText}, "  hi ", "hi", false},
		{Input{Type: InputText}, 5, "5", false},
		{Input{Type: InputText}, []any{}, nil, true},
		{Input{Type: InputText, Min: fp(3)}, "ab", nil, true},
		{Input{Type: InputText, Max: fp(1)}, "ab", nil, true},
		{Input{Type: InputText, Pattern: "^[a-z]+$"}, "ab1", nil, true},
		{Input{Type: InputText, Pattern: "^[a-z]+$"}, "ab", "ab", false},
		{Input{Type: InputText}, strings.Repeat("x", 70000), nil, true},
		{Input{Type: InputText, Enum: []any{"a", "b"}}, "c", nil, true},
		{Input{Type: InputText, Enum: []any{"a", "b"}}, "b", "b", false},
		{Input{Type: InputInteger}, 3, int64(3), false},
		{Input{Type: InputInteger}, int64(3), int64(3), false},
		{Input{Type: InputInteger}, 3.0, int64(3), false},
		{Input{Type: InputInteger}, 3.5, nil, true},
		{Input{Type: InputInteger}, json.Number("12"), int64(12), false},
		{Input{Type: InputInteger}, json.Number("1.2"), nil, true},
		{Input{Type: InputInteger}, " 7 ", int64(7), false},
		{Input{Type: InputInteger}, "x", nil, true},
		{Input{Type: InputInteger}, true, nil, true},
		{Input{Type: InputInteger, Min: fp(1), Max: fp(5)}, 9, nil, true},
		{Input{Type: InputBoolean}, true, true, false},
		{Input{Type: InputBoolean}, "false", false, false},
		{Input{Type: InputBoolean}, "nah", nil, true},
		{Input{Type: InputBoolean}, 1, nil, true},
		{Input{Type: InputIP}, "192.0.2.010", nil, true},
		{Input{Type: InputIP}, " 192.0.2.10 ", "192.0.2.10", false},
		{Input{Type: InputIP}, "2001:db8::1", "2001:db8::1", false},
		{Input{Type: InputIP}, "999.1.1.1", nil, true},
		{Input{Type: InputSubnet}, "198.51.100.7/24", "198.51.100.0/24", false},
		{Input{Type: InputSubnet}, "198.51.100.7", nil, true},
		{Input{Type: InputInterface}, "port1", "port1", false},
		{Input{Type: InputInterface}, "eth0.100", "eth0.100", false},
		{Input{Type: InputInterface}, "bad iface!", nil, true},
		{Input{Type: InputFile}, "configs/a.conf", "configs/a.conf", false},
		{Input{Type: InputFile}, "/etc/passwd", nil, true},
		{Input{Type: InputFile}, "configs/../../x", nil, true},
		{Input{Type: InputFile}, "", nil, true},
		{Input{Type: InputDevice}, "fgt-a", "fgt-a", false},
		{Input{Type: InputDeviceGroup}, "lab", "lab", false},
		{Input{Type: InputDevice}, "bad id!", nil, true},
		{Input{Type: InputSecret}, "vault:admin", "vault:admin", false},
		{Input{Type: InputTimeout}, "90s", "1m30s", false},
		{Input{Type: InputTimeout}, 30, "30s", false},
		{Input{Type: InputTimeout}, json.Number("1.5"), "1.5s", false},
		{Input{Type: InputTimeout}, "-1s", nil, true},
		{Input{Type: InputTimeout}, "soon", nil, true},
		{Input{Type: InputTimeout}, true, nil, true},
		{Input{Type: InputTimeout, Max: fp(10)}, "1m", nil, true},
	}
	for i, c := range cases {
		c.in.Name = "x"
		got, err := coerceInput(c.in, c.v)
		if (err != nil) != c.err || (!c.err && got != c.want) {
			t.Fatalf("case %d (%s %v): got %#v err %v", i, c.in.Type, c.v, got, err)
		}
	}
	d := &Definition{Inputs: []Input{{Name: "a", Type: InputInteger, Required: true}, {Name: "b", Type: InputText, Default: "d"}, {Name: "c", Type: InputText}}}
	out, err := d.CoerceInputs(map[string]any{"a": "4", "c": nil})
	if err != nil || out["a"] != int64(4) || out["b"] != "d" || len(out) != 2 {
		t.Fatal(out, err)
	}
	_, err = d.CoerceInputs(map[string]any{"z": 1, "a": "x"})
	if err == nil || !strings.Contains(err.Error(), "unknown input") || !strings.Contains(err.Error(), `input "a"`) {
		t.Fatal(err)
	}
	if _, err := d.CoerceInputs(nil); err == nil || !strings.Contains(err.Error(), "required") {
		t.Fatal(err)
	}
}

func TestCatalogAndSchema(t *testing.T) {
	var schema map[string]any
	if err := json.Unmarshal(Schema(), &schema); err != nil {
		t.Fatalf("schema.json is not valid JSON: %v", err)
	}
	if schema["$schema"] != "https://json-schema.org/draft/2020-12/schema" {
		t.Fatal("draft")
	}
	defs := schema["$defs"].(map[string]any)
	var enum []string
	for _, v := range defs["nodeType"].(map[string]any)["enum"].([]any) {
		enum = append(enum, v.(string))
	}
	sort.Strings(enum)
	var types []string
	for _, n := range Catalog() {
		types = append(types, n.Type)
		var p map[string]any
		if err := json.Unmarshal(n.Params, &p); err != nil || p["type"] != "object" {
			t.Fatalf("%s params schema: %v", n.Type, err)
		}
		if n.Title == "" || n.Description == "" || n.Category == "" {
			t.Fatalf("%s: incomplete spec", n.Type)
		}
		if _, ok := catalogByType[n.Type]; !ok {
			t.Fatal(n.Type)
		}
	}
	if !reflect.DeepEqual(enum, types) {
		t.Fatalf("schema node types %v != catalog %v", enum, types)
	}
	var inTypes []string
	for _, v := range defs["inputType"].(map[string]any)["enum"].([]any) {
		inTypes = append(inTypes, v.(string))
	}
	var want []string
	for _, it := range InputTypes {
		want = append(want, string(it))
	}
	if !reflect.DeepEqual(inTypes, want) {
		t.Fatalf("schema input types %v != %v", inTypes, want)
	}
	// Step fields in the schema match the Go struct's JSON names.
	props := defs["step"].(map[string]any)["properties"].(map[string]any)
	for _, f := range []string{"id", "name", "type", "params", "depends_on", "condition", "timeout", "retry", "on_failure", "goto", "outputs", "idempotent", "ui"} {
		if _, ok := props[f]; !ok {
			t.Fatalf("schema missing step.%s", f)
		}
	}
	b, _ := json.Marshal(Step{ID: "a", Type: "wait", DependsOn: []string{"b"}, OnFailure: "goto", Goto: "c", Retry: &Retry{Max: 1}})
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for k := range m {
		if _, ok := props[k]; !ok {
			t.Fatalf("struct field %q not in schema", k)
		}
	}
	// Catalog is a copy: mutating it does not affect the engine.
	c := Catalog()
	c[0].Type = "mutated"
	if Catalog()[0].Type == "mutated" {
		t.Fatal("catalog not copied")
	}
	if Schema()[0] = 'X'; Schema()[0] == 'X' {
		t.Fatal("schema not copied")
	}
}
