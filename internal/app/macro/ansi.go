package macro

// ansiStripper removes ANSI/VT escape sequences and control characters from a
// byte stream. It keeps state between Write calls so sequences split across
// frames are handled. CR, NUL, BEL, BS and other C0 controls except LF and TAB
// are dropped.
type ansiStripper struct {
	state int
}

const (
	stNormal = iota
	stEsc
	stCSI
	stOSC    // OSC / DCS / SOS / PM / APC string, ends with BEL or ST
	stOSCEsc // ESC seen inside a string
	stCharset
)

// Strip appends the printable content of p to dst.
func (a *ansiStripper) Strip(dst, p []byte) []byte {
	for _, c := range p {
		switch a.state {
		case stNormal:
			switch {
			case c == 0x1b:
				a.state = stEsc
			case c == 0x9b: // 8-bit CSI
				a.state = stCSI
			case c == '\n' || c == '\t':
				dst = append(dst, c)
			case c < 0x20 || c == 0x7f:
				// drop other controls
			default:
				dst = append(dst, c)
			}
		case stEsc:
			switch c {
			case '[':
				a.state = stCSI
			case ']', 'P', 'X', '^', '_':
				a.state = stOSC
			case '(', ')', '*', '+', '#', '%':
				a.state = stCharset
			default:
				a.state = stNormal
			}
		case stCSI:
			if c >= 0x40 && c <= 0x7e {
				a.state = stNormal
			}
		case stOSC:
			switch c {
			case 0x07:
				a.state = stNormal
			case 0x1b:
				a.state = stOSCEsc
			}
		case stOSCEsc:
			if c == '\\' {
				a.state = stNormal
			} else {
				a.state = stOSC
			}
		case stCharset:
			a.state = stNormal
		}
	}
	return dst
}

// StripANSI returns s without escape sequences or control characters.
func StripANSI(s string) string {
	var a ansiStripper
	return string(a.Strip(nil, []byte(s)))
}
