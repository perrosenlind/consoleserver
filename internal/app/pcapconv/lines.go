package pcapconv

import (
	"bufio"
	"bytes"
	"io"
	"regexp"
	"strings"
)

// lineReader yields cleaned console lines with bounded memory. A bare '\r'
// is treated as a line break (pager erase sequences, CRLF, overwritten
// lines); lines longer than MaxLine are dropped and counted.
type lineReader struct {
	r     *bufio.Reader
	st    *Stats
	queue []cline // segments of the current physical line, bounded by MaxLine
	acc   []byte
	// trail reports whether the line last returned by next had trailing
	// whitespace before cleaning (used to re-join terminal-width wraps).
	trail bool
}

type cline struct {
	s     string
	trail bool
}

func newLineReader(r io.Reader, st *Stats) *lineReader {
	br, ok := r.(*bufio.Reader)
	if !ok || br.Size() < 4096 {
		br = bufio.NewReaderSize(r, 64<<10)
	}
	return &lineReader{r: br, st: st}
}

// next returns the next cleaned line. It returns io.EOF at the end.
func (lr *lineReader) next() (string, error) {
	for len(lr.queue) == 0 {
		raw, err := lr.readRaw()
		if raw == nil && err != nil {
			return "", err
		}
		lr.st.Lines++
		for _, seg := range bytes.Split(raw, []byte{'\r'}) {
			c, tr := cleanLineTrail(seg)
			lr.queue = append(lr.queue, cline{c, tr})
		}
	}
	c := lr.queue[0]
	lr.queue = lr.queue[1:]
	lr.trail = c.trail
	return c.s, nil
}

// readRaw reads one '\n'-terminated line without the terminator. Overlong
// lines are skipped entirely. It returns (nil, err) at the end of input.
func (lr *lineReader) readRaw() ([]byte, error) {
	lr.acc = lr.acc[:0]
	tooLong := false
	for {
		frag, err := lr.r.ReadSlice('\n')
		if !tooLong {
			if len(lr.acc)+len(frag) > MaxLine+1 {
				tooLong = true
				lr.acc = lr.acc[:0]
			} else {
				lr.acc = append(lr.acc, frag...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if tooLong {
			lr.st.LongLines++
			if err != nil {
				return nil, err
			}
			tooLong = false
			continue
		}
		if err != nil && len(lr.acc) == 0 {
			return nil, err
		}
		return bytes.TrimSuffix(lr.acc, []byte{'\n'}), nil
	}
}

// cleanLine strips ANSI escape sequences, applies backspaces, removes
// control characters (except tab), pager markers and trailing whitespace.
func cleanLine(b []byte) string {
	s, _ := cleanLineTrail(b)
	return s
}

// cleanLineTrail is cleanLine that also reports whether trailing
// whitespace was removed.
func cleanLineTrail(b []byte) (string, bool) {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case c == 0x1b:
			i = skipEscape(b, i)
		case c == '\b':
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		case c == 0xef && i+2 < len(b) && b[i+1] == 0xbb && b[i+2] == 0xbf: // BOM
			i += 2
		case c == '\t' || (c >= 0x20 && c != 0x7f):
			out = append(out, c)
		}
	}
	s := string(out)
	if strings.Contains(s, "More") {
		s = moreRe.ReplaceAllString(s, "")
	}
	t := strings.TrimRight(s, " \t")
	return t, len(t) < len(s)
}

var moreRe = regexp.MustCompile(`\s*-+ ?\(?More\)?(\s+\d+%)? ?-+\s*`)

// skipEscape returns the index of the last byte of the escape sequence
// starting at b[i] (an ESC).
func skipEscape(b []byte, i int) int {
	if i+1 >= len(b) {
		return i
	}
	switch b[i+1] {
	case '[': // CSI: parameters/intermediates then a final byte 0x40..0x7e
		for j := i + 2; j < len(b); j++ {
			if b[j] >= 0x40 && b[j] <= 0x7e {
				return j
			}
		}
		return len(b) - 1
	case ']', 'P', '_', '^': // OSC/DCS/APC/PM: until BEL or ST (ESC \)
		for j := i + 2; j < len(b); j++ {
			if b[j] == 0x07 {
				return j
			}
			if b[j] == 0x1b && j+1 < len(b) && b[j+1] == '\\' {
				return j + 1
			}
		}
		return len(b) - 1
	case '(', ')', '*', '+', '#': // charset designation: one more byte
		if i+2 < len(b) {
			return i + 2
		}
		return len(b) - 1
	}
	return i + 1
}

var (
	promptRe  = regexp.MustCompile(`^[A-Za-z0-9][\w.\-]*( \([\w.\-]+\))? ?[#%]( |$|[a-z])|^[A-Za-z0-9][\w.\-]*>( |$|[a-z])|^[\w.\-]+@[\w.\-]+(:\S*)?[$#]( |$)`)
	trailerRe = regexp.MustCompile(`^\d+ packets? (received|dropped|captured|filtered|displayed)|^(tcpdump|tshark|listening on|reading from|Capturing on|kernel filter|pcap_lookupnet|Command fail|Unknown action)\b`)
)

// isNoise reports console lines that never carry packet data: blank lines,
// prompts and capture tool banners or trailers.
func isNoise(s string) bool {
	t := strings.TrimSpace(s)
	return t == "" || promptRe.MatchString(t) || trailerRe.MatchString(t)
}

// sampleLines splits a detection sample into cleaned lines (at most max).
func sampleLines(sample []byte, max int) []string {
	var out []string
	for _, l := range bytes.Split(sample, []byte{'\n'}) {
		for _, seg := range bytes.Split(l, []byte{'\r'}) {
			if len(out) >= max {
				return out
			}
			out = append(out, cleanLine(seg))
		}
	}
	return out
}
