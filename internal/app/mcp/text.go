package mcp

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// ansiRe matches CSI sequences, OSC strings (BEL or ST terminated), and
// two-byte ESC sequences.
var ansiRe = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[=>@-Z\\-_]|\x1b[()][0-9A-Za-z]`)

// StripANSI removes terminal escape sequences, normalises CRLF/CR to LF,
// applies backspaces and drops other control characters (except tab/LF).
// Invalid UTF-8 is replaced.
func StripANSI(s string) string {
	s = ansiRe.ReplaceAllString(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	out := make([]byte, 0, len(s))
	for _, r := range strings.ToValidUTF8(s, "\uFFFD") {
		switch {
		case r == '\n' || r == '\t':
			out = append(out, byte(r))
		case r == '\r':
			out = append(out, '\n')
		case r == '\b':
			if len(out) > 0 && out[len(out)-1] != '\n' {
				_, size := utf8.DecodeLastRune(out)
				out = out[:len(out)-size]
			}
		case r < 0x20 || r == 0x7f:
		default:
			out = utf8.AppendRune(out, r)
		}
	}
	return string(out)
}

// tailBuffer keeps at most max bytes, discarding the oldest.
type tailBuffer struct {
	max       int
	buf       []byte
	truncated bool
}

func newTailBuffer(max int) *tailBuffer { return &tailBuffer{max: max} }

func (t *tailBuffer) Write(p []byte) {
	t.buf = append(t.buf, p...)
	if over := len(t.buf) - t.max; over > 0 {
		t.buf = append(t.buf[:0], t.buf[over:]...)
		t.truncated = true
	}
}

func (t *tailBuffer) String() string { return string(t.buf) }
