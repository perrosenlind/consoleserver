package redact

import "unicode/utf8"

// Control bytes recognised by the line editor.
const (
	bs  = 0x08
	del = 0x7f
	esc = 0x1b
	ctU = 0x15 // kill line
	ctW = 0x17 // delete word
	ctC = 0x03
	ctZ = 0x1a
)

type escState uint8

const (
	escNone escState = iota
	escStart
	escCSI
	escSS3
	escOSC
)

// lineEditor reconstructs the edited text of one input line from raw
// keystrokes. It is a deliberately small model of a CLI line editor:
// printable bytes append, BS/DEL delete one rune, ^U clears, ^W deletes the
// previous word, ANSI escape sequences are dropped. Anything it cannot model
// (TAB completion, history recall, cursor movement, other control keys)
// marks the line uncertain.
type lineEditor struct {
	buf       []byte
	esc       escState
	uncertain bool
}

// isTerminator reports whether c ends an input line.
func isTerminator(c byte) bool {
	return c == '\r' || c == '\n' || c == ctC || c == ctZ
}

// feed applies one non-terminator byte.
func (l *lineEditor) feed(c byte) {
	switch l.esc {
	case escStart:
		switch c {
		case '[':
			l.esc = escCSI
		case 'O':
			l.esc = escSS3
		case ']':
			l.esc = escOSC
		default:
			l.esc = escNone
		}
		l.uncertain = true
		return
	case escCSI:
		if c >= 0x40 && c <= 0x7e {
			l.esc = escNone
		}
		return
	case escSS3:
		l.esc = escNone
		return
	case escOSC:
		if c == 0x07 {
			l.esc = escNone
		} else if c == esc {
			l.esc = escStart
		}
		return
	}
	switch {
	case c == esc:
		l.esc = escStart
	case c == bs || c == del:
		if len(l.buf) > 0 {
			_, n := utf8.DecodeLastRune(l.buf)
			l.buf = l.buf[:len(l.buf)-n]
		}
	case c == ctU:
		l.buf = l.buf[:0]
	case c == ctW:
		i := len(l.buf)
		for i > 0 && (l.buf[i-1] == ' ' || l.buf[i-1] == '\t') {
			i--
		}
		for i > 0 && l.buf[i-1] != ' ' && l.buf[i-1] != '\t' {
			i--
		}
		l.buf = l.buf[:i]
	case c == '\t':
		l.buf = append(l.buf, c)
		l.uncertain = true
	case c < 0x20:
		l.uncertain = true // ^A ^E ^P ^N ^R ^K ...: not modelled
	default:
		l.buf = append(l.buf, c)
	}
}

func (l *lineEditor) reset() {
	l.buf = l.buf[:0]
	l.esc = escNone
	l.uncertain = false
}
