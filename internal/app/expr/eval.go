package expr

import (
	"math"
	"reflect"
	"strconv"
	"strings"
)

type evaluator struct {
	env    Env
	steps  int
	limits Limits
}

func (ev *evaluator) charge(pos, n int) error {
	ev.steps += n
	if ev.steps > ev.limits.MaxSteps {
		return errf(KindLimit, pos, "evaluation exceeds %d steps", ev.limits.MaxSteps)
	}
	return nil
}

func (ev *evaluator) checkStr(pos int, s string) error {
	if len(s) > ev.limits.MaxStringLen {
		return errf(KindLimit, pos, "string result exceeds %d bytes", ev.limits.MaxStringLen)
	}
	return ev.charge(pos, len(s)/256)
}

func (ev *evaluator) eval(n *node) (any, error) {
	if err := ev.charge(n.pos, 1); err != nil {
		return nil, err
	}
	switch n.kind {
	case nLit:
		return n.val, nil
	case nRef:
		v, ok := ev.env[n.op]
		if !ok {
			return nil, &Error{Kind: KindUnresolved, Pos: n.pos, Path: n.op, Msg: "unknown variable"}
		}
		return normalize(v), nil
	case nMember:
		base, err := ev.eval(n.args[0])
		if err != nil {
			return nil, err
		}
		return ev.member(n, base, n.op)
	case nIndex:
		base, err := ev.eval(n.args[0])
		if err != nil {
			return nil, err
		}
		idx, err := ev.eval(n.args[1])
		if err != nil {
			return nil, err
		}
		if l, ok := base.([]any); ok {
			i, ok := idx.(int64)
			if !ok {
				return nil, errf(KindType, n.pos, "list index must be int, got %s", typeName(idx))
			}
			if i < 0 {
				i += int64(len(l))
			}
			if i < 0 || i >= int64(len(l)) {
				return nil, &Error{Kind: KindUnresolved, Pos: n.pos, Path: refPath(n), Msg: "index out of range"}
			}
			return normalize(l[i]), nil
		}
		return ev.member(n, base, stringify(idx))
	case nList:
		if len(n.args) > ev.limits.MaxListLen {
			return nil, errf(KindLimit, n.pos, "list too long")
		}
		out := make([]any, 0, len(n.args))
		for _, a := range n.args {
			v, err := ev.eval(a)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case nUnary:
		x, err := ev.eval(n.args[0])
		if err != nil {
			return nil, err
		}
		if n.op == "!" {
			return !Truthy(x), nil
		}
		num, ok := toNumber(x)
		if !ok {
			return nil, errf(KindType, n.pos, "cannot negate %s", typeName(x))
		}
		if i, ok := num.(int64); ok && i != math.MinInt64 {
			return -i, nil
		}
		return -asFloat(num), nil
	case nAnd:
		l, err := ev.eval(n.args[0])
		if err != nil {
			return nil, err
		}
		if !Truthy(l) {
			return false, nil
		}
		r, err := ev.eval(n.args[1])
		if err != nil {
			return nil, err
		}
		return Truthy(r), nil
	case nOr:
		l, err := ev.eval(n.args[0])
		if err != nil {
			return nil, err
		}
		if Truthy(l) {
			return true, nil
		}
		r, err := ev.eval(n.args[1])
		if err != nil {
			return nil, err
		}
		return Truthy(r), nil
	case nCond:
		c, err := ev.eval(n.args[0])
		if err != nil {
			return nil, err
		}
		if Truthy(c) {
			return ev.eval(n.args[1])
		}
		return ev.eval(n.args[2])
	case nBinary:
		l, err := ev.eval(n.args[0])
		if err != nil {
			return nil, err
		}
		r, err := ev.eval(n.args[1])
		if err != nil {
			return nil, err
		}
		return ev.binary(n, l, r)
	case nCall:
		return ev.call(n)
	}
	return nil, errf(KindEval, n.pos, "bad node")
}

func (ev *evaluator) member(n *node, base any, key string) (any, error) {
	switch b := base.(type) {
	case map[string]any:
		v, ok := b[key]
		if !ok {
			return nil, &Error{Kind: KindUnresolved, Pos: n.pos, Path: refPath(n), Msg: "missing key " + strconv.Quote(key)}
		}
		return normalize(v), nil
	case []any:
		if key == "length" {
			return int64(len(b)), nil
		}
		if i, err := strconv.Atoi(key); err == nil && i >= 0 && i < len(b) {
			return normalize(b[i]), nil
		}
		return nil, &Error{Kind: KindUnresolved, Pos: n.pos, Path: refPath(n), Msg: "index out of range"}
	case nil:
		return nil, &Error{Kind: KindUnresolved, Pos: n.pos, Path: refPath(n), Msg: "member of null"}
	}
	return nil, errf(KindType, n.pos, "cannot access %q of %s", key, typeName(base))
}

func (ev *evaluator) binary(n *node, l, r any) (any, error) {
	switch n.op {
	case "==":
		return equal(l, r), nil
	case "!=":
		return !equal(l, r), nil
	case "<", "<=", ">", ">=":
		c, err := compare(n, l, r)
		if err != nil {
			return nil, err
		}
		switch n.op {
		case "<":
			return c < 0, nil
		case "<=":
			return c <= 0, nil
		case ">":
			return c > 0, nil
		default:
			return c >= 0, nil
		}
	case "+":
		_, ls := l.(string)
		_, rs := r.(string)
		if ls || rs {
			s := stringify(l) + stringify(r)
			if err := ev.checkStr(n.pos, s); err != nil {
				return nil, err
			}
			return s, nil
		}
	}
	return arith(n, l, r)
}

func arith(n *node, l, r any) (any, error) {
	ln, lok := toNumber(l)
	rn, rok := toNumber(r)
	if !lok || !rok {
		return nil, errf(KindType, n.pos, "operator %s needs numbers, got %s and %s", n.op, typeName(l), typeName(r))
	}
	li, lInt := ln.(int64)
	ri, rInt := rn.(int64)
	if lInt && rInt {
		switch n.op {
		case "+":
			if s := li + ri; (s > li) == (ri > 0) {
				return s, nil
			}
		case "-":
			if s := li - ri; (s < li) == (ri > 0) {
				return s, nil
			}
		case "*":
			if li == 0 || ri == 0 {
				return int64(0), nil
			}
			if p := li * ri; p/ri == li && !(li == -1 && ri == math.MinInt64) && !(ri == -1 && li == math.MinInt64) {
				return p, nil
			}
		case "/":
			if ri == 0 {
				return nil, errf(KindEval, n.pos, "division by zero")
			}
			if li%ri == 0 && !(li == math.MinInt64 && ri == -1) {
				return li / ri, nil
			}
		case "%":
			if ri == 0 {
				return nil, errf(KindEval, n.pos, "division by zero")
			}
			if ri == -1 {
				return int64(0), nil
			}
			return li % ri, nil
		}
	}
	lf, rf := asFloat(ln), asFloat(rn)
	switch n.op {
	case "+":
		return lf + rf, nil
	case "-":
		return lf - rf, nil
	case "*":
		return lf * rf, nil
	case "/":
		if rf == 0 {
			return nil, errf(KindEval, n.pos, "division by zero")
		}
		return lf / rf, nil
	default: // %
		if rf == 0 {
			return nil, errf(KindEval, n.pos, "division by zero")
		}
		return math.Mod(lf, rf), nil
	}
}

func equal(l, r any) bool {
	l, r = normalize(l), normalize(r)
	if l == nil || r == nil {
		return l == nil && r == nil
	}
	ln, lok := l.(int64)
	lf, lfok := l.(float64)
	if lok || lfok {
		if rn, ok := toNumber(r); ok {
			if !lok {
				return lf == asFloat(rn)
			}
			if ri, ok := rn.(int64); ok {
				return ln == ri
			}
			return float64(ln) == asFloat(rn)
		}
		return false
	}
	switch r.(type) {
	case int64, float64:
		return equal(r, l)
	}
	if lb, ok := l.(bool); ok {
		rb, ok := r.(bool)
		return ok && lb == rb
	}
	return reflect.DeepEqual(l, r)
}

func compare(n *node, l, r any) (int, error) {
	ls, lstr := l.(string)
	rs, rstr := r.(string)
	if lstr && rstr {
		// Two numeric strings compare numerically; otherwise lexicographically.
		if ln, ok := toNumber(ls); ok {
			if rn, ok := toNumber(rs); ok {
				return cmpNum(ln, rn), nil
			}
		}
		return strings.Compare(ls, rs), nil
	}
	ln, lok := toNumber(l)
	rn, rok := toNumber(r)
	if _, isBool := l.(bool); isBool {
		lok = false
	}
	if _, isBool := r.(bool); isBool {
		rok = false
	}
	if !lok || !rok {
		return 0, errf(KindType, n.pos, "cannot compare %s and %s", typeName(l), typeName(r))
	}
	return cmpNum(ln, rn), nil
}

func cmpNum(a, b any) int {
	ai, aok := a.(int64)
	bi, bok := b.(int64)
	if aok && bok {
		switch {
		case ai < bi:
			return -1
		case ai > bi:
			return 1
		}
		return 0
	}
	af, bf := asFloat(a), asFloat(b)
	switch {
	case af < bf:
		return -1
	case af > bf:
		return 1
	}
	return 0
}
