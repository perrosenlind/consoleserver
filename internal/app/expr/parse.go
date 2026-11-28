package expr

import (
	"strconv"
	"strings"
)

type nodeKind int

const (
	nLit nodeKind = iota
	nRef
	nMember
	nIndex
	nUnary
	nBinary
	nAnd
	nOr
	nCond
	nCall
	nList
)

type node struct {
	kind nodeKind
	pos  int
	op   string // operator, identifier, member or function name
	val  any    // literal value
	args []*node
}

type parser struct {
	lx     *lexer
	tok    token
	nodes  int
	depth  int
	limits Limits
}

func newParser(src string, off int, lim Limits) (*parser, error) {
	p := &parser{lx: &lexer{src: src, off: off}, limits: lim}
	if err := p.advance(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *parser) advance() error {
	t, err := p.lx.next()
	if err != nil {
		return err
	}
	p.tok = t
	return nil
}

func (p *parser) isOp(s string) bool { return p.tok.kind == tOp && p.tok.text == s }

func (p *parser) expect(s string) error {
	if !p.isOp(s) {
		return errf(KindSyntax, p.tok.pos, "expected %q, got %s", s, p.describe())
	}
	return p.advance()
}

func (p *parser) describe() string {
	switch p.tok.kind {
	case tEOF:
		return "end of expression"
	case tStr:
		return strconv.Quote(p.tok.text)
	default:
		return strconv.Quote(p.tok.text)
	}
}

func (p *parser) mk(k nodeKind, pos int, op string, args ...*node) (*node, error) {
	p.nodes++
	if p.nodes > p.limits.MaxNodes {
		return nil, errf(KindLimit, pos, "expression exceeds %d nodes", p.limits.MaxNodes)
	}
	return &node{kind: k, pos: pos, op: op, args: args}, nil
}

func (p *parser) enter() error {
	p.depth++
	if p.depth > p.limits.MaxDepth {
		return errf(KindLimit, p.tok.pos, "expression nesting exceeds %d", p.limits.MaxDepth)
	}
	return nil
}

func (p *parser) leave() { p.depth-- }

func (p *parser) parseExpr() (*node, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer p.leave()
	c, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.isOp("?") {
		pos := p.tok.pos
		if err := p.advance(); err != nil {
			return nil, err
		}
		a, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		if err := p.expect(":"); err != nil {
			return nil, err
		}
		b, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		return p.mk(nCond, pos, "?", c, a, b)
	}
	return c, nil
}

type level struct {
	ops  []string
	kind nodeKind
}

var levels = []level{
	{[]string{"||"}, nOr},
	{[]string{"&&"}, nAnd},
	{[]string{"==", "!="}, nBinary},
	{[]string{"<", "<=", ">", ">="}, nBinary},
	{[]string{"+", "-"}, nBinary},
	{[]string{"*", "/", "%"}, nBinary},
}

func (p *parser) parseOr() (*node, error) { return p.parseLevel(0) }

func (p *parser) parseLevel(i int) (*node, error) {
	if i == len(levels) {
		return p.parseUnary()
	}
	left, err := p.parseLevel(i + 1)
	if err != nil {
		return nil, err
	}
	for {
		matched := ""
		for _, op := range levels[i].ops {
			if p.isOp(op) {
				matched = op
			}
		}
		if matched == "" {
			return left, nil
		}
		pos := p.tok.pos
		if err := p.advance(); err != nil {
			return nil, err
		}
		right, err := p.parseLevel(i + 1)
		if err != nil {
			return nil, err
		}
		left, err = p.mk(levels[i].kind, pos, matched, left, right)
		if err != nil {
			return nil, err
		}
	}
}

func (p *parser) parseUnary() (*node, error) {
	if p.isOp("!") || p.isOp("-") {
		if err := p.enter(); err != nil {
			return nil, err
		}
		defer p.leave()
		op, pos := p.tok.text, p.tok.pos
		if err := p.advance(); err != nil {
			return nil, err
		}
		x, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return p.mk(nUnary, pos, op, x)
	}
	return p.parsePostfix()
}

func (p *parser) parsePostfix() (*node, error) {
	x, err := p.parsePrimary()
	if err != nil {
		return nil, err
	}
	for {
		switch {
		case p.isOp("."):
			pos := p.tok.pos
			// Member names may contain '-', so lex them specially.
			name, err := p.lx.lexMemberName()
			if err != nil {
				return nil, err
			}
			if x, err = p.mk(nMember, pos, name.text, x); err != nil {
				return nil, err
			}
			if err := p.advance(); err != nil {
				return nil, err
			}
		case p.isOp("["):
			pos := p.tok.pos
			if err := p.advance(); err != nil {
				return nil, err
			}
			idx, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			if err := p.expect("]"); err != nil {
				return nil, err
			}
			if x, err = p.mk(nIndex, pos, "[]", x, idx); err != nil {
				return nil, err
			}
		default:
			return x, nil
		}
	}
}

func (p *parser) parsePrimary() (*node, error) {
	t := p.tok
	switch t.kind {
	case tNum:
		if err := p.advance(); err != nil {
			return nil, err
		}
		n, err := p.mk(nLit, t.pos, "")
		if err != nil {
			return nil, err
		}
		if strings.ContainsAny(t.text, ".eE") {
			f, err := strconv.ParseFloat(t.text, 64)
			if err != nil {
				return nil, errf(KindSyntax, t.pos, "bad number %q", t.text)
			}
			n.val = f
		} else {
			i, err := strconv.ParseInt(t.text, 10, 64)
			if err != nil {
				return nil, errf(KindSyntax, t.pos, "bad integer %q", t.text)
			}
			n.val = i
		}
		return n, nil
	case tStr:
		if len(t.text) > p.limits.MaxStringLen {
			return nil, errf(KindLimit, t.pos, "string literal too long")
		}
		if err := p.advance(); err != nil {
			return nil, err
		}
		n, err := p.mk(nLit, t.pos, "")
		if err != nil {
			return nil, err
		}
		n.val = t.text
		return n, nil
	case tIdent:
		if err := p.advance(); err != nil {
			return nil, err
		}
		switch t.text {
		case "true", "false":
			n, err := p.mk(nLit, t.pos, "")
			if err != nil {
				return nil, err
			}
			n.val = t.text == "true"
			return n, nil
		case "null", "nil":
			return p.mk(nLit, t.pos, "")
		}
		if p.isOp("(") {
			return p.parseCall(t)
		}
		return p.mk(nRef, t.pos, t.text)
	case tOp:
		switch t.text {
		case "(":
			if err := p.advance(); err != nil {
				return nil, err
			}
			x, err := p.parseExpr()
			if err != nil {
				return nil, err
			}
			return x, p.expect(")")
		case "[":
			if err := p.advance(); err != nil {
				return nil, err
			}
			var items []*node
			for !p.isOp("]") {
				it, err := p.parseExpr()
				if err != nil {
					return nil, err
				}
				items = append(items, it)
				if !p.isOp(",") {
					break
				}
				if err := p.advance(); err != nil {
					return nil, err
				}
			}
			if err := p.expect("]"); err != nil {
				return nil, err
			}
			return p.mk(nList, t.pos, "[", items...)
		}
	}
	return nil, errf(KindSyntax, t.pos, "unexpected %s", p.describe())
}

func (p *parser) parseCall(name token) (*node, error) {
	fn, ok := funcs[name.text]
	if !ok {
		return nil, errf(KindSyntax, name.pos, "unknown function %q", name.text)
	}
	if err := p.advance(); err != nil { // consume '('
		return nil, err
	}
	var args []*node
	for !p.isOp(")") {
		a, err := p.parseExpr()
		if err != nil {
			return nil, err
		}
		args = append(args, a)
		if !p.isOp(",") {
			break
		}
		if err := p.advance(); err != nil {
			return nil, err
		}
	}
	if err := p.expect(")"); err != nil {
		return nil, err
	}
	if len(args) < fn.min || (fn.max >= 0 && len(args) > fn.max) {
		return nil, errf(KindSyntax, name.pos, "%s: wrong number of arguments (%d)", name.text, len(args))
	}
	return p.mk(nCall, name.pos, name.text, args...)
}

// refPath returns the dotted path of a reference chain (a.b.c) or "".
func refPath(n *node) string {
	switch n.kind {
	case nRef:
		return n.op
	case nMember:
		if base := refPath(n.args[0]); base != "" {
			return base + "." + n.op
		}
	case nIndex:
		if base := refPath(n.args[0]); base != "" {
			if n.args[1].kind == nLit {
				return base + "." + stringify(n.args[1].val)
			}
			return base + ".*"
		}
	}
	return ""
}

func collectRefs(n *node, out map[string]struct{}) {
	if p := refPath(n); p != "" {
		out[p] = struct{}{}
		if n.kind == nIndex {
			collectRefs(n.args[1], out)
		}
		return
	}
	for _, a := range n.args {
		collectRefs(a, out)
	}
}
