package expr

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

type strer struct{}

func (strer) String() string { return "S" }

type myStr string

func testEnv() Env {
	return Env{
		"inputs": map[string]any{"device": "fgt-a", "count": 3, "flag": true, "ratio": 0.5, "empty": ""},
		"steps": map[string]any{
			"extract": map[string]any{"outputs": map[string]any{"ip": "192.0.2.10", "loss": "0", "lines": []any{"a", "b", "c"}}},
			"get-ip":  map[string]any{"outputs": map[string]any{"v": "x"}},
		},
		"list":  []string{"x", "y"},
		"smap":  map[string]string{"k": "v"},
		"n":     nil,
		"jn":    json.Number("42"),
		"u8":    uint8(7),
		"strer": strer{},
		"ms":    myStr("hello"),
		"ints":  []int{1, 2, 3},
		"im":    map[string]int{"a": 1},
		"ptr":   &[]int{9},
	}
}

func TestEval(t *testing.T) {
	env := testEnv()
	cases := []struct {
		src  string
		want any
	}{
		{"1", int64(1)},
		{"1.5", 1.5},
		{"2e3", 2000.0},
		{"'a\\n\\'b'", "a\n'b"},
		{`"q\"\\\t\r"`, "q\"\\\t\r"},
		{"true", true},
		{"false", false},
		{"null", nil},
		{"nil", nil},
		{"inputs.device", "fgt-a"},
		{"inputs.count", int64(3)},
		{"inputs['device']", "fgt-a"},
		{"steps.extract.outputs.ip", "192.0.2.10"},
		{"steps.get-ip.outputs.v", "x"},
		{"steps['get-ip'].outputs.v", "x"},
		{"steps.extract.outputs.lines[1]", "b"},
		{"steps.extract.outputs.lines[-1]", "c"},
		{"steps.extract.outputs.lines.0", "a"},
		{"steps.extract.outputs.lines.length", int64(3)},
		{"list[0]", "x"},
		{"smap.k", "v"},
		{"jn + 1", int64(43)},
		{"u8 * 2", int64(14)},
		{"strer", "S"},
		{"ms", "hello"},
		{"ints[2]", int64(3)},
		{"im.a", int64(1)},
		{"ptr[0]", int64(9)},
		{"1 + 2 * 3", int64(7)},
		{"(1 + 2) * 3", int64(9)},
		{"7 / 2", 3.5},
		{"8 / 2", int64(4)},
		{"7 % 3", int64(1)},
		{"7.5 % 2", 1.5},
		{"-3 - -2", int64(-1)},
		{"-inputs.ratio", -0.5},
		{"1.5 + 1", 2.5},
		{"3 * 0.5", 1.5},
		{"4.0 - 1", 3.0},
		{"9223372036854775807 + 1", 9223372036854775808.0},
		{"-9223372036854775807 - 10", -9223372036854775817.0},
		{"9223372036854775807 * 2", 18446744073709551614.0},
		{"0 * 5", int64(0)},
		{"5 % -1", int64(0)},
		{"'a' + 1", "a1"},
		{"1 + 'a'", "1a"},
		{"'2' + 3", "23"},
		{"'2' * 3", int64(6)},
		{"true + 1", int64(2)},
		{"false + 1", int64(1)},
		{"1 == 1.0", true},
		{"1.0 == 1", true},
		{"'1' == 1", true},
		{"1 == '1'", true},
		{"1.5 == '1.5'", true},
		{"1 == 'x'", false},
		{"'x' == 1", false},
		{"null == null", true},
		{"null == 0", false},
		{"true == true", true},
		{"true == 1", true},
		{"true == 'true'", false},
		{"'a' != 'b'", true},
		{"[1,2] == [1,2]", true},
		{"steps.extract.outputs.loss < 10", true},
		{"'10' > '9'", true},
		{"'b' > 'a'", true},
		{"'b' <= 'a'", false},
		{"2 >= 2", true},
		{"1.5 < 2", true},
		{"2 < 1.5", false},
		{"2 > 1.5", true},
		{"1.5 > 1.5", false},
		{"!true", false},
		{"!''", true},
		{"true && 'x'", true},
		{"false && missing", false},
		{"true || missing", true},
		{"false || 0", false},
		{"inputs.flag ? 'y' : 'n'", "y"},
		{"inputs.empty ? 'y' : 'n'", "n"},
		{"[1, 'a', true]", []any{int64(1), "a", true}},
		{"[]", []any{}},
		{"contains(inputs.device, 'fgt')", true},
		{"contains(steps.extract.outputs.lines, 'b')", true},
		{"contains(steps.extract.outputs.lines, 'z')", false},
		{"contains(inputs, 'device')", true},
		{"contains(123, 2)", true},
		{"matches(steps.extract.outputs.ip, '^192\\\\.0\\\\.2\\\\.')", true},
		{"capture('ip 192.0.2.7 up', '(\\\\d+\\\\.\\\\d+\\\\.\\\\d+\\\\.\\\\d+)')", "192.0.2.7"},
		{"capture('abc', 'b')", "b"},
		{"capture('k=v', '(?P<key>\\\\w)=(?P<val>\\\\w)', 'val')", "v"},
		{"capture('k=v', '(\\\\w)=(\\\\w)', 2)", "v"},
		{"capture('zzz', '(a)')", ""},
		{"lower('AbC')", "abc"},
		{"upper('abc')", "ABC"},
		{"trim('  x ')", "x"},
		{"upper(1)", "1"},
		{"split('a,b', ',')", []any{"a", "b"}},
		{"join(split('a,b,c', ','), '-')", "a-b-c"},
		{"join([1, 2.5, true, null], '|')", "1|2.5|true|"},
		{"len('abc')", int64(3)},
		{"len([1,2])", int64(2)},
		{"len(inputs)", int64(5)},
		{"len(null)", int64(0)},
		{"default(missing.x, 'd')", "d"},
		{"default(inputs.empty, 'd')", "d"},
		{"default(null, 1)", int64(1)},
		{"default(inputs.device, 'd')", "fgt-a"},
		{"int('42')", int64(42)},
		{"int(3.9)", int64(3)},
		{"int(' 7 ')", int64(7)},
		{"float('2.5')", 2.5},
		{"float(2)", 2.0},
		{"string(12)", "12"},
		{"string(1.25)", "1.25"},
		{"string(3.0)", "3"},
		{"string(1e20)", "1e+20"},
		{"string([1,'a'])", `[1,"a"]`},
		{"string(inputs.flag)", "true"},
		{"starts_with('router1', 'rout')", true},
		{"ends_with('router1', '1')", true},
		{"replace('a.b.c', '.', '/')", "a/b/c"},
		{"replace('abc', '', 'x')", "abc"},
	}
	for _, c := range cases {
		t.Run(c.src, func(t *testing.T) {
			got, err := Eval(c.src, env)
			if err != nil {
				t.Fatalf("err: %v", err)
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("got %#v want %#v", got, c.want)
			}
		})
	}
}

func TestEvalErrors(t *testing.T) {
	env := testEnv()
	cases := []struct {
		src  string
		kind error
	}{
		{"", ErrSyntax},
		{"1 +", ErrSyntax},
		{"(1", ErrSyntax},
		{"a b", ErrSyntax},
		{"'abc", ErrSyntax},
		{"'a\\", ErrSyntax},
		{"'\\q'", ErrSyntax},
		{"#", ErrSyntax},
		{"nofn(1)", ErrSyntax},
		{"lower()", ErrSyntax},
		{"lower(1, 2)", ErrSyntax},
		{"a.", ErrSyntax},
		{"a[1", ErrSyntax},
		{"[1, 2", ErrSyntax},
		{"1 ? 2", ErrSyntax},
		{"lower(1 2)", ErrSyntax},
		{")", ErrSyntax},
		{"99999999999999999999", ErrSyntax},
		{"missing", ErrUnresolved},
		{"inputs.nope", ErrUnresolved},
		{"n.x", ErrUnresolved},
		{"steps.extract.outputs.lines[9]", ErrUnresolved},
		{"steps.extract.outputs.lines.9", ErrUnresolved},
		{"steps.extract.outputs.lines['x']", ErrType},
		{"inputs.count.x", ErrType},
		{"-'x'", ErrType},
		{"'a' - 1", ErrType},
		{"[1] < 2", ErrType},
		{"true < 1", ErrType},
		{"1 < false", ErrType},
		{"1 / 0", ErrEval},
		{"1 % 0", ErrEval},
		{"1.5 / 0", ErrEval},
		{"1.5 % 0", ErrEval},
		{"matches('a', '(')", ErrEval},
		{"capture('a', 'a', 5)", ErrEval},
		{"capture('a', '(a)', true)", ErrType},
		{"lower([1])", ErrType},
		{"matches([1], 'a')", ErrType},
		{"matches('a', [1])", ErrType},
		{"capture([1], 'a')", ErrType},
		{"capture('a', [1])", ErrType},
		{"contains('a', [1])", ErrType},
		{"contains([1], missing)", ErrUnresolved},
		{"starts_with([1], 'a')", ErrType},
		{"starts_with('a', [1])", ErrType},
		{"split([1], ',')", ErrType},
		{"split('a', [1])", ErrType},
		{"join('a', ',')", ErrType},
		{"join([1], [2])", ErrType},
		{"len(1)", ErrType},
		{"int('x')", ErrType},
		{"int(1e300)", ErrEval},
		{"float('x')", ErrType},
		{"replace([1], 'a', 'b')", ErrType},
		{"default(1/0, 2)", ErrEval},
		{"missing && true", ErrUnresolved},
		{"true && missing", ErrUnresolved},
		{"missing || true", ErrUnresolved},
		{"false || missing", ErrUnresolved},
		{"missing ? 1 : 2", ErrUnresolved},
		{"!missing", ErrUnresolved},
		{"missing == 1", ErrUnresolved},
		{"1 == missing", ErrUnresolved},
		{"missing[0]", ErrUnresolved},
		{"list[missing]", ErrUnresolved},
		{"[missing]", ErrUnresolved},
		{"missing.x", ErrUnresolved},
		{"matches('a', strer.x)", ErrType},
	}
	for _, c := range cases {
		t.Run(c.src, func(t *testing.T) {
			_, err := Eval(c.src, env)
			if !errors.Is(err, c.kind) {
				t.Fatalf("got %v want %v", err, c.kind)
			}
			var e *Error
			if !errors.As(err, &e) || e.Error() == "" {
				t.Fatalf("not typed: %v", err)
			}
		})
	}
}

func TestUnresolvedPath(t *testing.T) {
	_, err := Eval("steps.x.outputs.ip", Env{"steps": map[string]any{}})
	var e *Error
	if !errors.As(err, &e) || e.Kind != KindUnresolved || e.Path != "steps.x" {
		t.Fatalf("got %#v", err)
	}
	if !IsUnresolved(err) || !strings.Contains(e.Error(), "steps.x") {
		t.Fatal(e.Error())
	}
}

func TestLimits(t *testing.T) {
	lim := Limits{MaxSourceLen: 50}
	if _, err := CompileWithLimits(strings.Repeat("1+", 30)+"1", lim); !errors.Is(err, ErrLimit) {
		t.Fatalf("source len: %v", err)
	}
	if _, err := CompileTemplateWithLimits(strings.Repeat("x", 60), lim); !errors.Is(err, ErrLimit) {
		t.Fatalf("template len: %v", err)
	}
	if _, err := CompileWithLimits(strings.Repeat("1+", 20)+"1", Limits{MaxNodes: 10}); !errors.Is(err, ErrLimit) {
		t.Fatalf("nodes: %v", err)
	}
	if _, err := Compile(strings.Repeat("(", 40) + "1" + strings.Repeat(")", 40)); !errors.Is(err, ErrLimit) {
		t.Fatalf("depth: %v", err)
	}
	if _, err := Compile(strings.Repeat("!", 40) + "1"); !errors.Is(err, ErrLimit) {
		t.Fatalf("unary depth: %v", err)
	}
	e, err := CompileWithLimits("[1,2,3,4,5]", Limits{MaxSteps: 3})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Eval(nil); !errors.Is(err, ErrLimit) {
		t.Fatalf("steps: %v", err)
	}
	if _, err := Eval("[1,2,3]", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := CompileWithLimits("'"+strings.Repeat("a", 20)+"'", Limits{MaxStringLen: 10}); !errors.Is(err, ErrLimit) {
		t.Fatalf("literal: %v", err)
	}
	long := Env{"s": strings.Repeat("a", 40)}
	e, _ = CompileWithLimits("s + s", Limits{MaxStringLen: 50})
	if _, err := e.Eval(long); !errors.Is(err, ErrLimit) {
		t.Fatalf("concat: %v", err)
	}
	e, _ = CompileWithLimits("replace(s, 'a', 'bb')", Limits{MaxStringLen: 50})
	if _, err := e.Eval(long); !errors.Is(err, ErrLimit) {
		t.Fatalf("replace: %v", err)
	}
	e, _ = CompileWithLimits("join([s, s], '')", Limits{MaxStringLen: 50})
	if _, err := e.Eval(long); !errors.Is(err, ErrLimit) {
		t.Fatalf("join: %v", err)
	}
	e, _ = CompileWithLimits("split(s, '')", Limits{MaxListLen: 10})
	if _, err := e.Eval(long); !errors.Is(err, ErrLimit) {
		t.Fatalf("split: %v", err)
	}
	e, _ = CompileWithLimits("[1,2,3]", Limits{MaxListLen: 2})
	if _, err := e.Eval(nil); !errors.Is(err, ErrLimit) {
		t.Fatalf("list: %v", err)
	}
	e, _ = CompileWithLimits("matches('a', s)", Limits{MaxRegexLen: 10})
	if _, err := e.Eval(long); !errors.Is(err, ErrLimit) {
		t.Fatalf("regex: %v", err)
	}
	e, _ = CompileWithLimits("capture('a', s)", Limits{MaxRegexLen: 10})
	if _, err := e.Eval(long); !errors.Is(err, ErrLimit) {
		t.Fatalf("regex capture: %v", err)
	}
	tl, _ := CompileTemplateWithLimits("${s}${s}", Limits{MaxStringLen: 50})
	if _, err := tl.Render(long); !errors.Is(err, ErrLimit) {
		t.Fatalf("template render: %v", err)
	}
	// contains over a huge list charges steps
	big := make([]any, 200)
	e, _ = CompileWithLimits("contains(l, 1)", Limits{MaxSteps: 50})
	if _, err := e.Eval(Env{"l": big}); !errors.Is(err, ErrLimit) {
		t.Fatalf("contains: %v", err)
	}
	e, _ = CompileWithLimits("matches(s, 'a')", Limits{MaxSteps: 5})
	if _, err := e.Eval(Env{"s": strings.Repeat("a", 1000)}); !errors.Is(err, ErrLimit) {
		t.Fatalf("matches cost: %v", err)
	}
	e, _ = CompileWithLimits("capture(s, 'a')", Limits{MaxSteps: 5})
	if _, err := e.Eval(Env{"s": strings.Repeat("a", 1000)}); !errors.Is(err, ErrLimit) {
		t.Fatalf("capture cost: %v", err)
	}
	e, _ = CompileWithLimits("split(s, ',')", Limits{MaxSteps: 5})
	if _, err := e.Eval(Env{"s": strings.Repeat("a,", 20)}); !errors.Is(err, ErrLimit) {
		t.Fatalf("split cost: %v", err)
	}
}

func TestRegexCacheBounded(t *testing.T) {
	for i := 0; i < reCacheMax+10; i++ {
		if _, err := Eval("matches('a', '"+strings.Repeat("a", i%50)+"x{0}"+strings.Repeat("b?", i/50)+"')", nil); err != nil {
			t.Fatal(err)
		}
	}
	reMu.Lock()
	n := len(reCache)
	reMu.Unlock()
	if n > reCacheMax {
		t.Fatalf("cache size %d", n)
	}
}

func TestTemplates(t *testing.T) {
	env := testEnv()
	cases := []struct {
		src  string
		want any
	}{
		{"plain", "plain"},
		{"", ""},
		{"${inputs.count}", int64(3)},
		{"${ inputs.flag }", true},
		{"ip=${steps.extract.outputs.ip}/24", "ip=192.0.2.10/24"},
		{"$${literal}", "${literal}"},
		{"a $${x} ${inputs.count}", "a ${x} 3"},
		{"${'}'}", "}"},
		{"${inputs.count}${inputs.count}", "33"},
		{"${steps.extract.outputs.lines}", []any{"a", "b", "c"}},
		{"$ {x}", "$ {x}"},
	}
	for _, c := range cases {
		got, err := Render(c.src, env)
		if err != nil {
			t.Fatalf("%q: %v", c.src, err)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Fatalf("%q: got %#v want %#v", c.src, got, c.want)
		}
	}
	for _, bad := range []string{"${", "${}", "${1 2}", "${(}", "x ${#}"} {
		if _, err := CompileTemplate(bad); !errors.Is(err, ErrSyntax) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if _, err := Render("${missing}", env); !IsUnresolved(err) {
		t.Fatal(err)
	}
	if _, err := Render("a${missing}", env); !IsUnresolved(err) {
		t.Fatal(err)
	}
	if _, err := Render("${", env); err == nil {
		t.Fatal("want error")
	}
	s, err := RenderString("${inputs.count}", env)
	if err != nil || s != "3" {
		t.Fatal(s, err)
	}
	if _, err := RenderString("${missing}", env); err == nil {
		t.Fatal("want error")
	}
	tp, _ := CompileTemplate("x ${inputs.device} ${steps.extract.outputs.ip} ${inputs.device}")
	if got := tp.Refs(); !reflect.DeepEqual(got, []string{"inputs.device", "steps.extract.outputs.ip"}) {
		t.Fatal(got)
	}
	if tp.IsLiteral() || tp.String() == "" {
		t.Fatal("literal")
	}
	lit, _ := CompileTemplate("abc")
	if !lit.IsLiteral() {
		t.Fatal("should be literal")
	}
	rs, err := tp.RenderString(env)
	if err != nil || rs != "x fgt-a 192.0.2.10 fgt-a" {
		t.Fatal(rs, err)
	}
	if _, err := tp.RenderString(Env{}); err == nil {
		t.Fatal("want err")
	}
	// node budget is shared across expressions in a template
	if _, err := CompileTemplateWithLimits("${1+1+1} ${1+1+1}", Limits{MaxNodes: 6}); !errors.Is(err, ErrLimit) {
		t.Fatal(err)
	}
}

func TestEvalBool(t *testing.T) {
	env := testEnv()
	for src, want := range map[string]bool{
		"inputs.flag":                   true,
		"${inputs.flag}":                true,
		"${inputs.count > 5}":           false,
		"inputs.count > 2 && true":      true,
		"steps.extract.outputs.loss":    false,
		"${steps.extract.outputs.loss}": false,
	} {
		got, err := EvalBool(src, env)
		if err != nil || got != want {
			t.Fatalf("%s: %v %v", src, got, err)
		}
	}
	if _, err := EvalBool("missing", env); err == nil {
		t.Fatal("want err")
	}
	if _, err := EvalBool("${missing}", env); err == nil {
		t.Fatal("want err")
	}
}

func TestExprRefsAndString(t *testing.T) {
	e, err := Compile("contains(steps.a.outputs.x, inputs.y) && vars['k'] == list[inputs.i] || ok")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"inputs.i", "inputs.y", "list.*", "ok", "steps.a.outputs.x", "vars.k"}
	if got := e.Refs(); !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
	if e.String() == "" {
		t.Fatal("string")
	}
	e2, _ := Compile("f.x[0].y")
	if got := e2.Refs(); !reflect.DeepEqual(got, []string{"f.x.0.y"}) {
		t.Fatal(got)
	}
	e3, _ := Compile("(1).x")
	if got := e3.Refs(); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestRenderValueAndTemplateRefs(t *testing.T) {
	env := testEnv()
	in := map[string]any{
		"a": "${inputs.count}",
		"b": []any{"x-${inputs.device}", 5, true},
		"c": map[string]any{"d": "plain"},
		"e": 1.5,
	}
	got, err := RenderValue(in, env)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"a": int64(3), "b": []any{"x-fgt-a", 5, true}, "c": map[string]any{"d": "plain"}, "e": 1.5}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%#v", got)
	}
	if _, err := RenderValue(map[string]any{"x": []any{"${missing}"}}, env); !IsUnresolved(err) {
		t.Fatal(err)
	}
	if _, err := RenderValue(map[string]any{"x": map[string]any{"y": "${missing}"}}, env); !IsUnresolved(err) {
		t.Fatal(err)
	}
	refs, err := TemplateRefs(in)
	if err != nil || !reflect.DeepEqual(refs, []string{"inputs.count", "inputs.device"}) {
		t.Fatal(refs, err)
	}
	if _, err := TemplateRefs([]any{map[string]any{"x": "${"}}); err == nil {
		t.Fatal("want err")
	}
	if _, err := TemplateRefs(map[string]any{"x": "${("}); err == nil {
		t.Fatal("want err")
	}
}

func TestTruthyAndString(t *testing.T) {
	for v, want := range map[any]bool{
		nil: false, true: true, false: false, int64(0): false, 2: true, 0.0: false, 0.1: true,
		"": false, "false": false, " FALSE ": false, "0": false, "no": true,
	} {
		if Truthy(v) != want {
			t.Fatalf("%#v", v)
		}
	}
	if Truthy([]any{}) || !Truthy([]any{1}) || Truthy(map[string]any{}) || !Truthy(map[string]any{"a": 1}) || !Truthy(struct{}{}) {
		t.Fatal("collections")
	}
	if String(nil) != "" || String(int64(5)) != "5" || String(map[string]any{"a": 1}) != `{"a":1}` {
		t.Fatal("string")
	}
	if String(map[string]any{"f": func() {}}) != "" {
		t.Fatal("unmarshalable")
	}
}

func TestNormalize(t *testing.T) {
	var nilp *int
	cases := []struct {
		in, want any
	}{
		{int8(1), int64(1)}, {int16(1), int64(1)}, {int32(1), int64(1)}, {uint(1), int64(1)},
		{uint16(1), int64(1)}, {uint32(1), int64(1)}, {uint64(1), int64(1)},
		{uint64(1 << 63), float64(1 << 63)}, {float32(1.5), 1.5},
		{json.Number("1.5"), 1.5}, {json.Number("x"), "x"},
		{myStr("a"), "a"}, {[2]int{1, 2}, []any{1, 2}},
		{map[int]int{1: 1}, map[int]int{1: 1}},
		{nilp, nil}, {struct{}{}, struct{}{}},
	}
	for _, c := range cases {
		if got := normalize(c.in); !reflect.DeepEqual(got, c.want) {
			t.Fatalf("%#v -> %#v", c.in, got)
		}
	}
	type myBool bool
	type myInt int
	type myFloat float64
	if normalize(myBool(true)) != true || normalize(myInt(2)) != int64(2) || normalize(myFloat(2)) != 2.0 {
		t.Fatal("reflect kinds")
	}
	if typeName(struct{}{}) != "struct {}" || typeName(nil) != "null" || typeName([]any{}) != "list" ||
		typeName(map[string]any{}) != "map" || typeName(true) != "bool" || typeName(1.0) != "float" {
		t.Fatal("typeName")
	}
	if _, ok := toNumber([]any{}); ok {
		t.Fatal("toNumber list")
	}
	if v, _ := toNumber(" 2.5 "); v != 2.5 {
		t.Fatal(v)
	}
}

func TestFunctionsList(t *testing.T) {
	fs := Functions()
	if len(fs) != len(funcs) || fs[0] != "capture" {
		t.Fatal(fs)
	}
	for i := 1; i < len(fs); i++ {
		if fs[i-1] > fs[i] {
			t.Fatal("unsorted")
		}
	}
}

func TestErrorKinds(t *testing.T) {
	for k, s := range map[Kind]error{KindSyntax: ErrSyntax, KindUnresolved: ErrUnresolved, KindType: ErrType, KindLimit: ErrLimit, KindEval: ErrEval} {
		e := &Error{Kind: k, Msg: "m"}
		if !errors.Is(e, s) {
			t.Fatal(k)
		}
	}
}

func TestConcurrentEval(t *testing.T) {
	e, _ := Compile("matches(inputs.device, 'fgt') && inputs.count > 1")
	env := testEnv()
	done := make(chan bool)
	for i := 0; i < 8; i++ {
		go func() {
			v, err := e.Eval(env)
			done <- err == nil && v == true
		}()
	}
	for i := 0; i < 8; i++ {
		if !<-done {
			t.Fatal("concurrent eval failed")
		}
	}
}
