package expr

import (
	"errors"
	"fmt"
)

// Kind classifies expression errors.
type Kind int

const (
	KindSyntax     Kind = iota + 1 // malformed source
	KindUnresolved                 // reference to an unknown variable / missing key
	KindType                       // operand of the wrong type
	KindLimit                      // a cost / size limit was exceeded
	KindEval                       // other runtime failure (division by zero, bad regex, arity)
)

// Sentinel errors matched with errors.Is.
var (
	ErrSyntax     = errors.New("expr: syntax error")
	ErrUnresolved = errors.New("expr: unresolved reference")
	ErrType       = errors.New("expr: type error")
	ErrLimit      = errors.New("expr: limit exceeded")
	ErrEval       = errors.New("expr: evaluation error")
)

// Error is the typed error returned by Compile and Eval.
type Error struct {
	Kind Kind
	Pos  int    // byte offset in the source (template offset for templates)
	Path string // dotted reference path for KindUnresolved
	Msg  string
}

func (e *Error) Error() string {
	if e.Path != "" {
		return fmt.Sprintf("%s at %d: %s (%s)", e.sentinel().Error(), e.Pos, e.Msg, e.Path)
	}
	return fmt.Sprintf("%s at %d: %s", e.sentinel().Error(), e.Pos, e.Msg)
}

func (e *Error) sentinel() error {
	switch e.Kind {
	case KindSyntax:
		return ErrSyntax
	case KindUnresolved:
		return ErrUnresolved
	case KindType:
		return ErrType
	case KindLimit:
		return ErrLimit
	default:
		return ErrEval
	}
}

// Unwrap lets errors.Is match the sentinel for the error's kind.
func (e *Error) Unwrap() error { return e.sentinel() }

func errf(k Kind, pos int, format string, a ...any) *Error {
	return &Error{Kind: k, Pos: pos, Msg: fmt.Sprintf(format, a...)}
}

// IsUnresolved reports whether err is (or wraps) an unresolved-reference error.
func IsUnresolved(err error) bool { return errors.Is(err, ErrUnresolved) }
