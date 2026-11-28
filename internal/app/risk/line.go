package risk

import (
	"bytes"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Control bytes. (Mirrors internal/app/redact's editor; kept separate so the
// packages stay independent.)
const (
	cBS  = 0x08
	cDEL = 0x7f
	cESC = 0x1b
	cU   = 0x15 // kill line
	cW   = 0x17 // delete word
	cC   = 0x03 // interrupt: abandons the line
	cZ   = 0x1a // Cisco "end": executes
)

type escState uint8

const (
	escNone escState = iota
	escStart
	escCSI
	escSS3
	escOSC
)

// lineEditor models a CLI input line from TX keystrokes (see redact).
type lineEditor struct {
	buf       []byte
	esc       escState
	uncertain bool
	overflow  bool // bytes were dropped: the line cannot be evaluated
	max       int
}

func (l *lineEditor) clone() lineEditor {
	c := *l
	c.buf = append(make([]byte, 0, len(l.buf)+16), l.buf...)
	return c
}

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
		} else if c == cESC {
			l.esc = escStart
		}
		return
	}
	switch {
	case c == cESC:
		l.esc = escStart
	case c == cBS || c == cDEL:
		if len(l.buf) > 0 {
			_, n := utf8.DecodeLastRune(l.buf)
			l.buf = l.buf[:len(l.buf)-n]
		}
	case c == cU:
		l.buf = l.buf[:0]
		l.uncertain = false
		l.overflow = false
	case c == cW:
		i := len(l.buf)
		for i > 0 && (l.buf[i-1] == ' ' || l.buf[i-1] == '\t') {
			i--
		}
		for i > 0 && l.buf[i-1] != ' ' && l.buf[i-1] != '\t' {
			i--
		}
		l.buf = l.buf[:i]
	case c == '\t':
		l.add(c)
		l.uncertain = true
	case c < 0x20:
		l.uncertain = true
	default:
		l.add(c)
	}
}

func (l *lineEditor) add(c byte) {
	if l.max > 0 && len(l.buf) >= l.max {
		l.uncertain = true
		l.overflow = true
		return
	}
	l.buf = append(l.buf, c)
}

func (l *lineEditor) reset() {
	l.buf = l.buf[:0]
	l.esc = escNone
	l.uncertain = false
	l.overflow = false
}

// displayLine tracks the device's current output line from RX echo: a small
// single-line terminal model (overwrite at cursor, CR, BS, CSI K/C/D/G/P/@).
type displayLine struct {
	buf    []byte
	cur    int
	esc    escState
	params []byte
	max    int
}

func (d *displayLine) feed(p []byte) {
	for _, c := range p {
		d.feedByte(c)
	}
}

func (d *displayLine) feedByte(c byte) {
	switch d.esc {
	case escStart:
		switch c {
		case '[':
			d.esc = escCSI
			d.params = d.params[:0]
		case ']':
			d.esc = escOSC
		default:
			d.esc = escNone
		}
		return
	case escCSI:
		if c >= 0x40 && c <= 0x7e {
			d.esc = escNone
			d.csi(c)
		} else if len(d.params) < 16 {
			d.params = append(d.params, c)
		}
		return
	case escOSC:
		if c == 0x07 {
			d.esc = escNone
		} else if c == cESC {
			d.esc = escStart
		}
		return
	}
	switch {
	case c == cESC:
		d.esc = escStart
	case c == '\n':
		d.buf, d.cur = d.buf[:0], 0
	case c == '\r':
		d.cur = 0
	case c == cBS:
		if d.cur > 0 {
			d.cur--
		}
	case c == '\t':
		for n := 8 - d.cur%8; n > 0; n-- {
			d.put(' ')
		}
	case c < 0x20 || c == cDEL:
		// bell etc.
	default:
		d.put(c)
	}
}

func (d *displayLine) put(c byte) {
	if d.max > 0 && d.cur >= d.max {
		return
	}
	if d.cur < len(d.buf) {
		d.buf[d.cur] = c
	} else {
		for len(d.buf) < d.cur {
			d.buf = append(d.buf, ' ')
		}
		d.buf = append(d.buf, c)
	}
	d.cur++
}

func (d *displayLine) csi(final byte) {
	n := 1
	if len(d.params) > 0 {
		if v, err := strconv.Atoi(string(d.params)); err == nil {
			n = v
		} else {
			n = -1 // multiple/unknown params
		}
	}
	switch final {
	case 'K':
		mode := 0
		if len(d.params) > 0 {
			mode = n
		}
		switch mode {
		case 0:
			if d.cur < len(d.buf) {
				d.buf = d.buf[:d.cur]
			}
		case 1:
			for i := 0; i < d.cur && i < len(d.buf); i++ {
				d.buf[i] = ' '
			}
		case 2:
			d.buf = d.buf[:0]
		}
	case 'D':
		if n < 1 {
			n = 1
		}
		d.cur = max(0, d.cur-n)
	case 'C':
		if n < 1 {
			n = 1
		}
		d.cur += n
		if d.max > 0 && d.cur > d.max {
			d.cur = d.max
		}
	case 'G':
		if n < 1 {
			n = 1
		}
		d.cur = n - 1
		if d.max > 0 && d.cur > d.max {
			d.cur = d.max
		}
	case 'P': // delete n chars at cursor
		if n < 1 {
			n = 1
		}
		if d.cur < len(d.buf) {
			end := min(len(d.buf), d.cur+n)
			d.buf = append(d.buf[:d.cur], d.buf[end:]...)
		}
	case '@': // insert n blanks
		if n < 1 {
			n = 1
		}
		if d.cur < len(d.buf) {
			ins := bytes.Repeat([]byte{' '}, n)
			d.buf = append(d.buf[:d.cur], append(ins, d.buf[d.cur:]...)...)
			if d.max > 0 && len(d.buf) > d.max {
				d.buf = d.buf[:d.max]
			}
		}
	}
}

// text returns the visible line (trailing blanks trimmed).
func (d *displayLine) text() string {
	return string(bytes.TrimRight(d.buf, " "))
}

// promptMarks end a CLI prompt: "FGT # ", "R1#", "user@host> ", "$ ",
// "[edit] % ", "[admin@MikroTik] > ", "FGT-LAB-A login: ", "Username: ".
const promptMarks = "#>$%]:"

// lineCandidates returns the texts a display line may hold as a command:
// the whole (trimmed) line plus the text after the first and the last
// occurrence of every prompt marker. Splitting only adds candidates, so a
// marker inside the command itself can never hide a match. nil for a blank
// line.
func lineCandidates(disp string) []string {
	disp = strings.TrimSpace(disp)
	if disp == "" {
		return nil
	}
	out := []string{disp}
	add := func(i int) {
		if t := strings.TrimSpace(disp[i+1:]); t != "" {
			for _, o := range out {
				if o == t {
					return
				}
			}
			out = append(out, t)
		}
	}
	for _, m := range []byte(promptMarks) {
		if i := strings.IndexByte(disp, m); i >= 0 {
			add(i)
			if j := strings.LastIndexByte(disp, m); j != i {
				add(j)
			}
		}
	}
	return out
}

// longestTail is the longest candidate after a prompt marker (the likely
// typed text), or "" when the line shows no prompt.
func longestTail(cands []string) string {
	best := ""
	for _, c := range cands[min(1, len(cands)):] {
		if len(c) > len(best) {
			best = c
		}
	}
	return best
}
