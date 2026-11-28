// Package expr is a small, safe, deterministic expression and template
// language used by macros and workflows.
//
// Templates embed expressions in text with ${...}; "$${" yields a literal
// "${". A template that is exactly one ${expr} evaluates to the typed value
// of expr; otherwise the result is the concatenated string.
//
// Expressions support:
//   - literals: integers, floats, 'single' or "double" quoted strings with
//     \n \r \t \\ \' \" escapes, true, false, null, lists [a, b]
//   - references: inputs.device, steps.extract.outputs.ip, a["key"], a[0]
//     (member names may contain '-': steps.get-ip.outputs)
//   - operators (by precedence, lowest first): ?:, ||, &&, == !=,
//     < <= > >=, + -, * / %, unary ! -
//   - functions: contains, matches, capture, lower, upper, trim, split, join,
//     len, default, int, float, string, starts_with, ends_with, replace
//
// There are no loops, assignments, I/O, clocks or randomness, and evaluation
// is bounded by Limits (source length, AST nodes, nesting depth, evaluation
// steps, string and list sizes, regex length). Regexes use RE2 (linear time).
// Numeric strings are coerced in comparisons and arithmetic so that values
// captured from device output ("0", "12.5") compare naturally.
package expr

import (
	"sort"
	"strings"
)

// Env holds the variables visible to an expression.
type Env map[string]any

// Limits bound compile- and run-time cost. Zero fields take defaults.
type Limits struct {
	MaxSourceLen int // bytes of expression/template source (default 4096)
	MaxNodes     int // AST nodes (default 512)
	MaxDepth     int // nesting depth (default 32)
	MaxSteps     int // evaluation steps (default 10000)
	MaxStringLen int // bytes of any produced string (default 65536)
	MaxListLen   int // elements of any produced list (default 1024)
	MaxRegexLen  int // bytes of a regex pattern (default 512)
}

// DefaultLimits are the limits used when none are given.
var DefaultLimits = Limits{
	MaxSourceLen: 4096,
	MaxNodes:     512,
	MaxDepth:     32,
	MaxSteps:     10000,
	MaxStringLen: 64 << 10,
	MaxListLen:   1024,
	MaxRegexLen:  512,
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits
	if l.MaxSourceLen > 0 {
		d.MaxSourceLen = l.MaxSourceLen
	}
	if l.MaxNodes > 0 {
		d.MaxNodes = l.MaxNodes
	}
	if l.MaxDepth > 0 {
		d.MaxDepth = l.MaxDepth
	}
	if l.MaxSteps > 0 {
		d.MaxSteps = l.MaxSteps
	}
	if l.MaxStringLen > 0 {
		d.MaxStringLen = l.MaxStringLen
	}
	if l.MaxListLen > 0 {
		d.MaxListLen = l.MaxListLen
	}
	if l.MaxRegexLen > 0 {
		d.MaxRegexLen = l.MaxRegexLen
	}
	return d
}

// Expr is a compiled expression. It is immutable and safe for concurrent use.
type Expr struct {
	src    string
	root   *node
	limits Limits
}

// Compile parses an expression (without ${ }) using DefaultLimits.
func Compile(src string) (*Expr, error) { return CompileWithLimits(src, Limits{}) }

// CompileWithLimits parses an expression with explicit limits.
func CompileWithLimits(src string, lim Limits) (*Expr, error) {
	lim = lim.withDefaults()
	if len(src) > lim.MaxSourceLen {
		return nil, errf(KindLimit, 0, "expression longer than %d bytes", lim.MaxSourceLen)
	}
	p, err := newParser(src, 0, lim)
	if err != nil {
		return nil, err
	}
	if p.tok.kind == tEOF {
		return nil, errf(KindSyntax, 0, "empty expression")
	}
	root, err := p.parseExpr()
	if err != nil {
		return nil, err
	}
	if p.tok.kind != tEOF {
		return nil, errf(KindSyntax, p.tok.pos, "unexpected %s", p.describe())
	}
	return &Expr{src: src, root: root, limits: lim}, nil
}

// String returns the source.
func (e *Expr) String() string { return e.src }

// Eval evaluates the expression against env.
func (e *Expr) Eval(env Env) (any, error) {
	ev := &evaluator{env: env, limits: e.limits}
	return ev.eval(e.root)
}

// Refs returns the sorted, de-duplicated reference paths used by the
// expression (e.g. "steps.extract.outputs.ip"). Dynamic indexes appear as "*".
func (e *Expr) Refs() []string {
	m := map[string]struct{}{}
	collectRefs(e.root, m)
	return sortedKeys(m)
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Eval compiles and evaluates src in one call.
func Eval(src string, env Env) (any, error) {
	e, err := Compile(src)
	if err != nil {
		return nil, err
	}
	return e.Eval(env)
}

// EvalBool evaluates src and returns its truthiness. A condition may be
// written either bare ("a == 1") or as a template ("${a == 1}").
func EvalBool(src string, env Env) (bool, error) {
	if strings.Contains(src, "${") {
		v, err := Render(src, env)
		if err != nil {
			return false, err
		}
		return Truthy(v), nil
	}
	v, err := Eval(src, env)
	if err != nil {
		return false, err
	}
	return Truthy(v), nil
}

type part struct {
	lit  string
	expr *node
	pos  int
}

// Template is a compiled template.
type Template struct {
	src    string
	parts  []part
	limits Limits
}

// CompileTemplate parses a template using DefaultLimits.
func CompileTemplate(src string) (*Template, error) { return CompileTemplateWithLimits(src, Limits{}) }

// CompileTemplateWithLimits parses a template with explicit limits.
func CompileTemplateWithLimits(src string, lim Limits) (*Template, error) {
	lim = lim.withDefaults()
	if len(src) > lim.MaxSourceLen {
		return nil, errf(KindLimit, 0, "template longer than %d bytes", lim.MaxSourceLen)
	}
	t := &Template{src: src, limits: lim}
	var lit strings.Builder
	nodes := 0
	i := 0
	for i < len(src) {
		if strings.HasPrefix(src[i:], "$${") {
			lit.WriteString("${")
			i += 3
			continue
		}
		if !strings.HasPrefix(src[i:], "${") {
			lit.WriteByte(src[i])
			i++
			continue
		}
		if lit.Len() > 0 {
			t.parts = append(t.parts, part{lit: lit.String()})
			lit.Reset()
		}
		start := i
		sub := lim
		sub.MaxNodes = lim.MaxNodes - nodes
		p, err := newParser(src[i+2:], i+2, sub)
		if err != nil {
			return nil, err
		}
		if p.isOp("}") {
			return nil, errf(KindSyntax, start, "empty ${}")
		}
		root, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if !p.isOp("}") {
			if p.tok.kind == tEOF {
				return nil, errf(KindSyntax, start, "unterminated ${")
			}
			return nil, errf(KindSyntax, p.tok.pos, "expected '}', got %s", p.describe())
		}
		nodes += p.nodes
		t.parts = append(t.parts, part{expr: root, pos: start})
		i = p.tok.pos + 1
	}
	if lit.Len() > 0 {
		t.parts = append(t.parts, part{lit: lit.String()})
	}
	return t, nil
}

// String returns the source.
func (t *Template) String() string { return t.src }

// IsLiteral reports whether the template contains no expressions.
func (t *Template) IsLiteral() bool {
	for _, p := range t.parts {
		if p.expr != nil {
			return false
		}
	}
	return true
}

// Render evaluates the template. A template consisting of exactly one
// expression returns that expression's typed value.
func (t *Template) Render(env Env) (any, error) {
	ev := &evaluator{env: env, limits: t.limits}
	if len(t.parts) == 1 && t.parts[0].expr != nil {
		return ev.eval(t.parts[0].expr)
	}
	var b strings.Builder
	for _, p := range t.parts {
		if p.expr == nil {
			b.WriteString(p.lit)
		} else {
			v, err := ev.eval(p.expr)
			if err != nil {
				return nil, err
			}
			b.WriteString(stringify(v))
		}
		if b.Len() > t.limits.MaxStringLen {
			return nil, errf(KindLimit, p.pos, "template result exceeds %d bytes", t.limits.MaxStringLen)
		}
	}
	return b.String(), nil
}

// RenderString renders and stringifies the result.
func (t *Template) RenderString(env Env) (string, error) {
	v, err := t.Render(env)
	if err != nil {
		return "", err
	}
	return stringify(v), nil
}

// Refs returns the reference paths used anywhere in the template.
func (t *Template) Refs() []string {
	m := map[string]struct{}{}
	for _, p := range t.parts {
		if p.expr != nil {
			collectRefs(p.expr, m)
		}
	}
	return sortedKeys(m)
}

// Render compiles and renders a template in one call.
func Render(src string, env Env) (any, error) {
	t, err := CompileTemplate(src)
	if err != nil {
		return nil, err
	}
	return t.Render(env)
}

// RenderString compiles and renders a template to a string.
func RenderString(src string, env Env) (string, error) {
	v, err := Render(src, env)
	if err != nil {
		return "", err
	}
	return stringify(v), nil
}

// RenderValue renders every string inside v (recursively through maps and
// lists) as a template. Non-string scalars pass through unchanged.
func RenderValue(v any, env Env) (any, error) {
	switch x := v.(type) {
	case string:
		if !strings.Contains(x, "${") {
			return x, nil
		}
		return Render(x, env)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			r, err := RenderValue(e, env)
			if err != nil {
				return nil, err
			}
			out[k] = r
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			r, err := RenderValue(e, env)
			if err != nil {
				return nil, err
			}
			out[i] = r
		}
		return out, nil
	}
	return v, nil
}

// TemplateRefs returns the reference paths used by all templates inside v.
// Strings that fail to compile are reported via the returned error.
func TemplateRefs(v any) ([]string, error) {
	m := map[string]struct{}{}
	var walk func(v any) error
	walk = func(v any) error {
		switch x := v.(type) {
		case string:
			if !strings.Contains(x, "${") {
				return nil
			}
			t, err := CompileTemplate(x)
			if err != nil {
				return err
			}
			for _, r := range t.Refs() {
				m[r] = struct{}{}
			}
		case map[string]any:
			for _, e := range x {
				if err := walk(e); err != nil {
					return err
				}
			}
		case []any:
			for _, e := range x {
				if err := walk(e); err != nil {
					return err
				}
			}
		}
		return nil
	}
	err := walk(v)
	return sortedKeys(m), err
}
