// Package textline turns raw console bytes into clean, bounded text lines.
//
// It strips ANSI/VT escape sequences (CSI, OSC, DCS/SOS/PM/APC, two-byte
// ESC sequences and ESC+intermediate sequences) statefully, so a sequence
// split across log records is still removed. It is shared by log search
// (§20) and the text export of replay (§17, docs/12-storage.md §4.5).
package textline

import (
	"io"
)

type state uint8

const (
	stNormal    state = iota
	stEsc             // after ESC
	stCSI             // ESC [ ... final byte 0x40-0x7e
	stString          // OSC / DCS / SOS / PM / APC body, until BEL or ST
	stStringEsc       // ESC seen inside a string (possible ST)
	stEscInter        // ESC + intermediate (0x20-0x2f), e.g. ESC ( B
)

// Stripper removes escape sequences from a byte stream. The zero value is
// ready to use. It is not safe for concurrent use.
type Stripper struct {
	st state
}

// Reset clears any partial escape-sequence state (used after a gap or a seek).
func (s *Stripper) Reset() { s.st = stNormal }

// Strip appends to dst the bytes of src that are not part of an escape
// sequence and returns the extended slice. Control characters other than
// escape sequences are passed through unchanged.
func (s *Stripper) Strip(dst, src []byte) []byte {
	for _, c := range src {
		switch s.st {
		case stEsc:
			switch {
			case c == '[':
				s.st = stCSI
			case c == ']' || c == 'P' || c == 'X' || c == '^' || c == '_':
				s.st = stString
			case c >= 0x20 && c <= 0x2f:
				s.st = stEscInter
			case c == 0x1b:
				// ESC ESC: stay in escape state.
			default:
				s.st = stNormal // two-byte sequence (ESC 7, ESC M, ESC c, ...)
			}
			continue
		case stCSI:
			switch {
			case c >= 0x40 && c <= 0x7e:
				s.st = stNormal
			case c == 0x1b:
				s.st = stEsc
			case c == 0x18 || c == 0x1a: // CAN/SUB abort the sequence
				s.st = stNormal
			}
			continue
		case stEscInter:
			if c >= 0x30 && c <= 0x7e {
				s.st = stNormal
			} else if c == 0x1b {
				s.st = stEsc
			} else if c < 0x20 || c > 0x2f {
				s.st = stNormal
			}
			continue
		case stString:
			if c == 0x07 || c == 0x18 || c == 0x1a {
				s.st = stNormal
			} else if c == 0x1b {
				s.st = stStringEsc
			}
			continue
		case stStringEsc:
			if c == '\\' {
				s.st = stNormal
			} else if c != 0x1b {
				s.st = stString
			}
			continue
		}
		if c == 0x1b {
			s.st = stEsc
			continue
		}
		// 8-bit C1 controls (0x9b CSI ...) are ambiguous with UTF-8
		// continuation bytes and are passed through.
		dst = append(dst, c)
	}
	return dst
}

// StripWriter is an io.Writer that writes its input to W with escape
// sequences removed. It never buffers more than one Write's worth of output.
type StripWriter struct {
	W   io.Writer
	s   Stripper
	buf []byte
}

// NewStripWriter returns a StripWriter writing to w.
func NewStripWriter(w io.Writer) *StripWriter { return &StripWriter{W: w} }

// Write implements io.Writer. It reports len(p) on success, as io.Writer
// requires, even though fewer bytes reach W.
func (w *StripWriter) Write(p []byte) (int, error) {
	w.buf = w.s.Strip(w.buf[:0], p)
	if len(w.buf) > 0 {
		if _, err := w.W.Write(w.buf); err != nil {
			return 0, err
		}
	}
	if cap(w.buf) > 64<<10 {
		w.buf = nil // do not pin a large buffer after a big write
	}
	return len(p), nil
}

// StripString returns s without escape sequences (stateless convenience).
func StripString(s string) string {
	var st Stripper
	return string(st.Strip(make([]byte, 0, len(s)), []byte(s)))
}

// DefaultMaxLine bounds assembled lines.
const DefaultMaxLine = 4096

// Line is one assembled text line.
type Line struct {
	// TS is the timestamp (unix ns) of the record holding the line's first byte.
	TS int64
	// Text is the line without terminator, escape sequences or control bytes.
	Text string
	// Split is true when the line hit MaxLine and was cut; the remainder
	// continues as the next Line.
	Split bool
}

// Assembler splits a byte stream into Lines. ANSI sequences are stripped
// statefully; CR and other C0 controls are dropped, TAB becomes a space and
// BS/DEL delete the previous byte. Lines are bounded to MaxLine bytes.
type Assembler struct {
	MaxLine int
	strip   Stripper
	buf     []byte
	startTS int64
	has     bool // a line is in progress (startTS valid)
	scratch []byte
}

// NewAssembler returns an Assembler with the given bound (<=0: DefaultMaxLine).
func NewAssembler(maxLine int) *Assembler {
	if maxLine <= 0 {
		maxLine = DefaultMaxLine
	}
	return &Assembler{MaxLine: maxLine, buf: make([]byte, 0, 256)}
}

// Reset discards any partial line and escape state.
func (a *Assembler) Reset() {
	a.buf = a.buf[:0]
	a.has = false
	a.strip.Reset()
}

// Feed consumes data received at ts and calls emit for each completed line.
func (a *Assembler) Feed(ts int64, data []byte, emit func(Line)) {
	a.scratch = a.strip.Strip(a.scratch[:0], data)
	for _, c := range a.scratch {
		if !a.has {
			a.has = true
			a.startTS = ts
		}
		switch {
		case c == '\n':
			emit(Line{TS: a.startTS, Text: string(a.buf)})
			a.buf = a.buf[:0]
			a.has = false
		case c == 0x08 || c == 0x7f:
			if len(a.buf) > 0 {
				a.buf = a.buf[:len(a.buf)-1]
			}
		case c == '\t':
			a.add(' ', ts, emit)
		case c < 0x20:
			// CR and other C0 controls are dropped.
		default:
			a.add(c, ts, emit)
		}
	}
	if cap(a.scratch) > 64<<10 {
		a.scratch = nil
	}
}

func (a *Assembler) add(c byte, ts int64, emit func(Line)) {
	if len(a.buf) >= a.MaxLine {
		emit(Line{TS: a.startTS, Text: string(a.buf), Split: true})
		a.buf = a.buf[:0]
		a.startTS = ts
	}
	a.buf = append(a.buf, c)
}

// Flush emits the partial line, if it holds any text, and resets the line
// (escape state is kept).
func (a *Assembler) Flush(emit func(Line)) {
	if a.has && len(a.buf) > 0 {
		emit(Line{TS: a.startTS, Text: string(a.buf)})
	}
	a.buf = a.buf[:0]
	a.has = false
}

// Partial returns the text of the line in progress.
func (a *Assembler) Partial() string { return string(a.buf) }
