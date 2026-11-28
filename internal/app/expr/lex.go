package expr

import (
	"strings"
)

type tokKind int

const (
	tEOF tokKind = iota
	tNum
	tStr
	tIdent
	tOp
)

type token struct {
	kind tokKind
	text string // operator text, identifier, raw number, or decoded string
	pos  int
}

type lexer struct {
	src string
	pos int
	off int // offset added to reported positions
}

func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isIdentChar(c byte) bool { return isIdentStart(c) || c == '-' || (c >= '0' && c <= '9') }

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

var twoCharOps = []string{"&&", "||", "==", "!=", "<=", ">="}

const oneCharOps = ".[](),!<>+-*/%?:}"

func (l *lexer) next() (token, error) {
	for l.pos < len(l.src) && strings.IndexByte(" \t\r\n", l.src[l.pos]) >= 0 {
		l.pos++
	}
	start := l.pos
	if l.pos >= len(l.src) {
		return token{kind: tEOF, pos: start + l.off}, nil
	}
	c := l.src[l.pos]
	switch {
	case isDigit(c):
		for l.pos < len(l.src) && isDigit(l.src[l.pos]) {
			l.pos++
		}
		if l.pos+1 < len(l.src) && l.src[l.pos] == '.' && isDigit(l.src[l.pos+1]) {
			l.pos++
			for l.pos < len(l.src) && isDigit(l.src[l.pos]) {
				l.pos++
			}
		}
		if l.pos < len(l.src) && (l.src[l.pos] == 'e' || l.src[l.pos] == 'E') {
			p := l.pos + 1
			if p < len(l.src) && (l.src[p] == '+' || l.src[p] == '-') {
				p++
			}
			if p < len(l.src) && isDigit(l.src[p]) {
				l.pos = p
				for l.pos < len(l.src) && isDigit(l.src[l.pos]) {
					l.pos++
				}
			}
		}
		return token{kind: tNum, text: l.src[start:l.pos], pos: start + l.off}, nil
	case isIdentStart(c):
		// Plain identifiers stop at '-' so "a-b" stays arithmetic; member
		// names after '.' may contain '-' (see lexMemberName).
		for l.pos < len(l.src) && (isIdentStart(l.src[l.pos]) || isDigit(l.src[l.pos])) {
			l.pos++
		}
		return token{kind: tIdent, text: l.src[start:l.pos], pos: start + l.off}, nil
	case c == '"' || c == '\'':
		return l.lexString(c)
	}
	if l.pos+1 < len(l.src) {
		two := l.src[l.pos : l.pos+2]
		for _, op := range twoCharOps {
			if two == op {
				l.pos += 2
				return token{kind: tOp, text: op, pos: start + l.off}, nil
			}
		}
	}
	if strings.IndexByte(oneCharOps, c) >= 0 {
		l.pos++
		return token{kind: tOp, text: string(c), pos: start + l.off}, nil
	}
	return token{}, errf(KindSyntax, start+l.off, "unexpected character %q", c)
}

// lexMemberName lexes a member name after '.', which may contain '-'
// (e.g. steps.get-ip.outputs).
func (l *lexer) lexMemberName() (token, error) {
	start := l.pos
	if l.pos >= len(l.src) || !(isIdentStart(l.src[l.pos]) || isDigit(l.src[l.pos])) {
		return token{}, errf(KindSyntax, start+l.off, "expected member name after '.'")
	}
	for l.pos < len(l.src) && isIdentChar(l.src[l.pos]) {
		l.pos++
	}
	return token{kind: tIdent, text: l.src[start:l.pos], pos: start + l.off}, nil
}

func (l *lexer) lexString(q byte) (token, error) {
	start := l.pos
	l.pos++
	var b strings.Builder
	for l.pos < len(l.src) {
		c := l.src[l.pos]
		switch {
		case c == q:
			l.pos++
			return token{kind: tStr, text: b.String(), pos: start + l.off}, nil
		case c == '\\':
			if l.pos+1 >= len(l.src) {
				return token{}, errf(KindSyntax, l.pos+l.off, "unterminated escape")
			}
			e := l.src[l.pos+1]
			switch e {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '\\', '\'', '"':
				b.WriteByte(e)
			default:
				return token{}, errf(KindSyntax, l.pos+l.off, "unknown escape \\%c", e)
			}
			l.pos += 2
		default:
			b.WriteByte(c)
			l.pos++
		}
	}
	return token{}, errf(KindSyntax, start+l.off, "unterminated string")
}
