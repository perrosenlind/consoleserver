package expr

import (
	"math"
	"regexp"
	"strings"
	"sync"
)

type fnSpec struct {
	min, max int // max < 0 = variadic
	// lazy functions receive unevaluated nodes (default)
	lazy bool
	call func(ev *evaluator, n *node, args []any) (any, error)
}

var funcs map[string]fnSpec

func init() {
	funcs = map[string]fnSpec{
		"contains":    {min: 2, max: 2, call: fnContains},
		"matches":     {min: 2, max: 2, call: fnMatches},
		"capture":     {min: 2, max: 3, call: fnCapture},
		"lower":       {min: 1, max: 1, call: strFn(strings.ToLower)},
		"upper":       {min: 1, max: 1, call: strFn(strings.ToUpper)},
		"trim":        {min: 1, max: 1, call: strFn(strings.TrimSpace)},
		"split":       {min: 2, max: 2, call: fnSplit},
		"join":        {min: 2, max: 2, call: fnJoin},
		"len":         {min: 1, max: 1, call: fnLen},
		"default":     {min: 2, max: 2, lazy: true},
		"int":         {min: 1, max: 1, call: fnInt},
		"float":       {min: 1, max: 1, call: fnFloat},
		"string":      {min: 1, max: 1, call: func(ev *evaluator, n *node, a []any) (any, error) { return stringify(a[0]), nil }},
		"starts_with": {min: 2, max: 2, call: str2Fn(strings.HasPrefix)},
		"ends_with":   {min: 2, max: 2, call: str2Fn(strings.HasSuffix)},
		"replace":     {min: 3, max: 3, call: fnReplace},
	}
}

// Functions returns the names of the built-in functions (for editors/docs).
func Functions() []string {
	out := make([]string, 0, len(funcs))
	for k := range funcs {
		out = append(out, k)
	}
	sortStrings(out)
	return out
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func (ev *evaluator) call(n *node) (any, error) {
	fn := funcs[n.op]
	if fn.lazy { // default(x, fallback): fallback when x is unresolved, null or ""
		v, err := ev.eval(n.args[0])
		if err != nil {
			if !IsUnresolved(err) {
				return nil, err
			}
			v = nil
		}
		if v == nil || v == "" {
			return ev.eval(n.args[1])
		}
		return v, nil
	}
	args := make([]any, len(n.args))
	for i, a := range n.args {
		v, err := ev.eval(a)
		if err != nil {
			return nil, err
		}
		args[i] = v
	}
	return fn.call(ev, n, args)
}

func strArg(n *node, v any, fn string) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case int64, float64, bool, nil:
		return stringify(x), nil
	}
	return "", errf(KindType, n.pos, "%s: expected string, got %s", fn, typeName(v))
}

func strFn(f func(string) string) func(*evaluator, *node, []any) (any, error) {
	return func(ev *evaluator, n *node, a []any) (any, error) {
		s, err := strArg(n, a[0], n.op)
		if err != nil {
			return nil, err
		}
		return f(s), nil
	}
}

func str2Fn(f func(string, string) bool) func(*evaluator, *node, []any) (any, error) {
	return func(ev *evaluator, n *node, a []any) (any, error) {
		s, err := strArg(n, a[0], n.op)
		if err != nil {
			return nil, err
		}
		t, err := strArg(n, a[1], n.op)
		if err != nil {
			return nil, err
		}
		return f(s, t), nil
	}
}

func fnContains(ev *evaluator, n *node, a []any) (any, error) {
	switch c := a[0].(type) {
	case []any:
		if err := ev.charge(n.pos, len(c)); err != nil {
			return nil, err
		}
		for _, x := range c {
			if equal(x, a[1]) {
				return true, nil
			}
		}
		return false, nil
	case map[string]any:
		_, ok := c[stringify(a[1])]
		return ok, nil
	}
	s, err := strArg(n, a[0], "contains")
	if err != nil {
		return nil, err
	}
	sub, err := strArg(n, a[1], "contains")
	if err != nil {
		return nil, err
	}
	return strings.Contains(s, sub), nil
}

// Regex cache: bounded; cleared when full. Go's RE2 engine guarantees
// linear-time matching, so patterns cannot cause catastrophic backtracking.
var (
	reMu    sync.Mutex
	reCache = map[string]*regexp.Regexp{}
)

const reCacheMax = 128

func (ev *evaluator) regex(n *node, pat string) (*regexp.Regexp, error) {
	if len(pat) > ev.limits.MaxRegexLen {
		return nil, errf(KindLimit, n.pos, "regex longer than %d bytes", ev.limits.MaxRegexLen)
	}
	reMu.Lock()
	defer reMu.Unlock()
	if re, ok := reCache[pat]; ok {
		return re, nil
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, errf(KindEval, n.pos, "bad regex: %v", err)
	}
	if len(reCache) >= reCacheMax {
		clear(reCache)
	}
	reCache[pat] = re
	return re, nil
}

func fnMatches(ev *evaluator, n *node, a []any) (any, error) {
	s, err := strArg(n, a[0], "matches")
	if err != nil {
		return nil, err
	}
	p, err := strArg(n, a[1], "matches")
	if err != nil {
		return nil, err
	}
	re, err := ev.regex(n, p)
	if err != nil {
		return nil, err
	}
	if err := ev.charge(n.pos, len(s)/64); err != nil {
		return nil, err
	}
	return re.MatchString(s), nil
}

// capture(s, re[, group]) returns the given capture group (default 1, or 0
// when the pattern has no groups) of the first match, or "" when none.
func fnCapture(ev *evaluator, n *node, a []any) (any, error) {
	s, err := strArg(n, a[0], "capture")
	if err != nil {
		return nil, err
	}
	p, err := strArg(n, a[1], "capture")
	if err != nil {
		return nil, err
	}
	re, err := ev.regex(n, p)
	if err != nil {
		return nil, err
	}
	if err := ev.charge(n.pos, len(s)/64); err != nil {
		return nil, err
	}
	g := 1
	if re.NumSubexp() == 0 {
		g = 0
	}
	if len(a) == 3 {
		switch x := a[2].(type) {
		case int64:
			g = int(x)
		case string:
			g = re.SubexpIndex(x)
		default:
			return nil, errf(KindType, n.pos, "capture: group must be int or name")
		}
	}
	if g < 0 || g > re.NumSubexp() {
		return nil, errf(KindEval, n.pos, "capture: no group %v", a[len(a)-1])
	}
	m := re.FindStringSubmatch(s)
	if m == nil {
		return "", nil
	}
	return m[g], nil
}

func fnSplit(ev *evaluator, n *node, a []any) (any, error) {
	s, err := strArg(n, a[0], "split")
	if err != nil {
		return nil, err
	}
	sep, err := strArg(n, a[1], "split")
	if err != nil {
		return nil, err
	}
	parts := strings.SplitN(s, sep, ev.limits.MaxListLen+1)
	if len(parts) > ev.limits.MaxListLen {
		return nil, errf(KindLimit, n.pos, "split: more than %d elements", ev.limits.MaxListLen)
	}
	if err := ev.charge(n.pos, len(parts)); err != nil {
		return nil, err
	}
	out := make([]any, len(parts))
	for i, p := range parts {
		out[i] = p
	}
	return out, nil
}

func fnJoin(ev *evaluator, n *node, a []any) (any, error) {
	l, ok := a[0].([]any)
	if !ok {
		return nil, errf(KindType, n.pos, "join: expected list, got %s", typeName(a[0]))
	}
	sep, err := strArg(n, a[1], "join")
	if err != nil {
		return nil, err
	}
	parts := make([]string, len(l))
	for i, x := range l {
		parts[i] = stringify(x)
	}
	s := strings.Join(parts, sep)
	if err := ev.checkStr(n.pos, s); err != nil {
		return nil, err
	}
	return s, nil
}

func fnLen(ev *evaluator, n *node, a []any) (any, error) {
	switch x := a[0].(type) {
	case string:
		return int64(len(x)), nil
	case []any:
		return int64(len(x)), nil
	case map[string]any:
		return int64(len(x)), nil
	case nil:
		return int64(0), nil
	}
	return nil, errf(KindType, n.pos, "len: unsupported %s", typeName(a[0]))
}

func fnInt(ev *evaluator, n *node, a []any) (any, error) {
	v, ok := toNumber(a[0])
	if !ok {
		return nil, errf(KindType, n.pos, "int: cannot convert %s", typeName(a[0]))
	}
	if f, isF := v.(float64); isF {
		if f > math.MaxInt64 || f < math.MinInt64 {
			return nil, errf(KindEval, n.pos, "int: out of range")
		}
		return int64(f), nil
	}
	return v, nil
}

func fnFloat(ev *evaluator, n *node, a []any) (any, error) {
	v, ok := toNumber(a[0])
	if !ok {
		return nil, errf(KindType, n.pos, "float: cannot convert %s", typeName(a[0]))
	}
	return asFloat(v), nil
}

func fnReplace(ev *evaluator, n *node, a []any) (any, error) {
	var s [3]string
	for i := range s {
		v, err := strArg(n, a[i], "replace")
		if err != nil {
			return nil, err
		}
		s[i] = v
	}
	if s[1] == "" {
		return s[0], nil
	}
	cnt := strings.Count(s[0], s[1])
	if int64(len(s[0]))+int64(cnt)*int64(len(s[2])-len(s[1])) > int64(ev.limits.MaxStringLen) {
		return nil, errf(KindLimit, n.pos, "replace: result too long")
	}
	r := strings.ReplaceAll(s[0], s[1], s[2])
	if err := ev.checkStr(n.pos, r); err != nil {
		return nil, err
	}
	return r, nil
}
