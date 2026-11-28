package trigger

// LineAssembler turns a raw console byte stream into clean text lines. It
// strips ANSI/VT escape sequences statefully (so sequences split across
// frames are handled), drops CR and other control bytes, applies backspace,
// and bounds every line to MaxLine bytes (longer lines are emitted in
// MaxLine chunks).
type LineAssembler struct {
	MaxLine int
	state   ansiState
	buf     []byte
}

type ansiState uint8

const (
	stNormal   ansiState = iota
	stEsc                // after ESC
	stCSI                // ESC [ ... final byte 0x40-0x7e
	stOSC                // ESC ] ... BEL or ESC \
	stOSCEsc             // ESC inside OSC/DCS (possible ST)
	stEscInter           // ESC + intermediate (0x20-0x2f) e.g. ESC ( B
	stDCS                // ESC P / ESC X / ESC ^ / ESC _ ... ST
)

// DefaultMaxLine bounds assembled lines.
const DefaultMaxLine = 4096

// NewLineAssembler returns an assembler with the given bound (<=0: default).
func NewLineAssembler(maxLine int) *LineAssembler {
	if maxLine <= 0 {
		maxLine = DefaultMaxLine
	}
	return &LineAssembler{MaxLine: maxLine, buf: make([]byte, 0, 256)}
}

// Reset discards any partial line and escape state (used after a gap).
func (a *LineAssembler) Reset() {
	a.buf = a.buf[:0]
	a.state = stNormal
}

// Partial returns the current incomplete line.
func (a *LineAssembler) Partial() string { return string(a.buf) }

// Feed consumes data and calls emit for each completed line (without the
// terminator).
func (a *LineAssembler) Feed(data []byte, emit func(string)) {
	for _, c := range data {
		switch a.state {
		case stEsc:
			switch {
			case c == '[':
				a.state = stCSI
			case c == ']':
				a.state = stOSC
			case c == 'P' || c == 'X' || c == '^' || c == '_':
				a.state = stDCS
			case c >= 0x20 && c <= 0x2f:
				a.state = stEscInter
			default:
				a.state = stNormal // two-byte sequence (ESC 7, ESC M, ...)
			}
			continue
		case stCSI:
			if c >= 0x40 && c <= 0x7e {
				a.state = stNormal
			} else if c == 0x1b {
				a.state = stEsc
			}
			continue
		case stEscInter:
			if c >= 0x30 && c <= 0x7e {
				a.state = stNormal
			}
			continue
		case stOSC, stDCS:
			if c == 0x07 {
				a.state = stNormal
			} else if c == 0x1b {
				a.state = stOSCEsc
			}
			continue
		case stOSCEsc:
			if c == '\\' {
				a.state = stNormal
			} else if c != 0x1b {
				a.state = stOSC
			}
			continue
		}
		switch {
		case c == 0x1b:
			a.state = stEsc
		case c == '\n':
			emit(string(a.buf))
			a.buf = a.buf[:0]
		case c == 0x08 || c == 0x7f: // backspace / DEL
			if len(a.buf) > 0 {
				a.buf = a.buf[:len(a.buf)-1]
			}
		case c == '\t':
			a.appendByte(' ', emit)
		case c < 0x20: // CR and other C0 controls
		default:
			a.appendByte(c, emit)
		}
	}
}

func (a *LineAssembler) appendByte(c byte, emit func(string)) {
	if len(a.buf) >= a.MaxLine {
		emit(string(a.buf))
		a.buf = a.buf[:0]
	}
	a.buf = append(a.buf, c)
}

// StripANSI returns s with escape sequences and control characters removed
// (stateless convenience over LineAssembler; newlines are preserved).
func StripANSI(s string) string {
	a := NewLineAssembler(len(s) + 1)
	out := make([]byte, 0, len(s))
	first := true
	a.Feed([]byte(s), func(l string) {
		if !first {
			out = append(out, '\n')
		}
		first = false
		out = append(out, l...)
	})
	if p := a.Partial(); p != "" || !first {
		if !first {
			out = append(out, '\n')
		}
		out = append(out, p...)
	}
	return string(out)
}
