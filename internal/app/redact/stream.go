package redact

import "bytes"

// Stream limits.
const (
	DefaultMaxLine       = 4096
	DefaultMaxBlockLines = 1024
	rxTailSize           = 256
)

// blockState masks multi-line private-key blocks.
type blockState struct {
	in    bool
	lines int
	max   int
}

// line returns the logged form of one complete line (without terminator),
// handling PEM block state. ok=false means "use normal redaction".
func (b *blockState) line(rs *RuleSet, line []byte) (masked bool) {
	if b.in {
		b.lines++
		if rs.pemEnd.Match(line) || b.lines >= b.max {
			b.in = false
			b.lines = 0
		}
		return true
	}
	if loc := rs.pemBeg.FindIndex(line); loc != nil {
		if !rs.pemEnd.Match(line[loc[1]:]) {
			b.in = true
			b.lines = 0
			return true
		}
	}
	return false
}

// Stream redacts the logged copy of one session's TX. It assembles input
// into lines (see package doc) and is not safe for concurrent use; Redactor
// wraps it with a per-session lock.
type Stream struct {
	rs      *RuleSet
	t       Target
	maxLine int

	ed        lineEditor
	armed     bool // RX tail is a password prompt
	lineArmed bool // current line started/ended while armed: mask entirely
	block     blockState
	rxTail    []byte
}

// NewStream returns a TX stream for target t. maxLine <= 0 uses DefaultMaxLine.
func NewStream(rs *RuleSet, t Target, maxLine int) *Stream {
	if maxLine <= 0 {
		maxLine = DefaultMaxLine
	}
	return &Stream{rs: rs, t: t, maxLine: maxLine,
		block: blockState{max: DefaultMaxBlockLines}}
}

// Write consumes raw TX bytes and returns the redacted logged copy of every
// line completed by p (nil if none completed). p is not retained.
func (s *Stream) Write(p []byte) []byte {
	var out []byte
	for _, c := range p {
		if isTerminator(c) {
			if s.armed {
				s.lineArmed = true
			}
			out = s.emit(out, true)
			out = append(out, c)
			continue
		}
		if s.armed {
			s.lineArmed = true
		}
		s.ed.feed(c)
		if len(s.ed.buf) >= s.maxLine {
			out = s.emit(out, false)
		}
	}
	return out
}

// Flush emits the redacted pending partial line (e.g. on idle or close).
func (s *Stream) Flush() []byte {
	if len(s.ed.buf) == 0 {
		return nil
	}
	return s.emit(nil, false)
}

// Pending reports the number of buffered (unlogged) edited bytes.
func (s *Stream) Pending() int { return len(s.ed.buf) }

// emit appends the logged form of the current line to out and resets the
// line. final=true when the line was terminated (prompt arming consumed).
func (s *Stream) emit(out []byte, final bool) []byte {
	line := s.ed.buf
	switch {
	case s.lineArmed:
		if len(line) > 0 {
			out = append(out, s.rs.repl...)
		}
	case s.block.line(s.rs, line):
		if len(line) > 0 {
			out = append(out, s.rs.repl...)
		}
	default:
		out = append(out, s.rs.Redact(line, s.t)...)
	}
	s.ed.reset()
	if final {
		s.lineArmed = false
		s.armed = false
	}
	return out
}

// ObserveRX feeds recent equipment output so password prompts arm masking of
// the next TX line.
func (s *Stream) ObserveRX(p []byte) {
	if len(p) == 0 {
		return
	}
	s.rxTail = appendTail(s.rxTail, p, rxTailSize)
	// A new output line before any TX means the prompt was abandoned.
	if bytes.ContainsAny(p, "\r\n") && len(s.ed.buf) == 0 && !s.lineArmed {
		s.armed = false
	}
	cur := s.rxTail
	if i := bytes.LastIndexAny(cur, "\r\n"); i >= 0 {
		cur = cur[i+1:] // the prompt (if any) is on the current output line
	}
	if s.rs.isPrompt(stripANSI(cur)) {
		s.armed = true
	}
}

// Armed reports whether the next TX line will be masked entirely.
func (s *Stream) Armed() bool { return s.armed || s.lineArmed }

// appendTail appends p to tail keeping at most max bytes.
func appendTail(tail, p []byte, max int) []byte {
	if len(p) >= max {
		tail = append(tail[:0], p[len(p)-max:]...)
		return tail
	}
	if over := len(tail) + len(p) - max; over > 0 {
		n := copy(tail, tail[over:])
		tail = tail[:n]
	}
	return append(tail, p...)
}

// stripANSI removes ESC sequences (CSI, SS3, OSC, 2-byte) and NULs.
func stripANSI(b []byte) []byte {
	if bytes.IndexByte(b, esc) < 0 && bytes.IndexByte(b, 0) < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	st := escNone
	for _, c := range b {
		switch st {
		case escStart:
			switch c {
			case '[':
				st = escCSI
			case 'O':
				st = escSS3
			case ']':
				st = escOSC
			default:
				st = escNone
			}
			continue
		case escCSI:
			if c >= 0x40 && c <= 0x7e {
				st = escNone
			}
			continue
		case escSS3:
			st = escNone
			continue
		case escOSC:
			if c == 0x07 {
				st = escNone
			} else if c == esc {
				st = escStart
			}
			continue
		}
		if c == esc {
			st = escStart
			continue
		}
		if c == 0 {
			continue
		}
		out = append(out, c)
	}
	return out
}

// RXStream is an opt-in line-buffered redactor for the logged copy of RX
// (device echo of typed secrets, "show running-config" output). Output is
// logged per line (LF) or per MaxLine chunk; call Flush on idle so prompts
// without a trailing newline reach the log. Raw bytes (including ANSI) are
// preserved except for masked spans.
type RXStream struct {
	rs      *RuleSet
	t       Target
	maxLine int
	buf     []byte
	block   blockState
}

// NewRXStream returns an RX stream. maxLine <= 0 uses DefaultMaxLine.
func NewRXStream(rs *RuleSet, t Target, maxLine int) *RXStream {
	if maxLine <= 0 {
		maxLine = DefaultMaxLine
	}
	return &RXStream{rs: rs, t: t, maxLine: maxLine, block: blockState{max: DefaultMaxBlockLines}}
}

// Write consumes RX bytes and returns the redacted logged copy of every
// completed line.
func (r *RXStream) Write(p []byte) []byte {
	var out []byte
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		chunk := p
		if i >= 0 {
			chunk = p[:i+1]
		}
		room := r.maxLine - len(r.buf)
		if len(chunk) > room {
			chunk = chunk[:room]
			i = -1
		}
		r.buf = append(r.buf, chunk...)
		p = p[len(chunk):]
		if i >= 0 || len(r.buf) >= r.maxLine {
			out = r.emit(out)
		}
	}
	return out
}

// Flush emits the redacted pending partial line.
func (r *RXStream) Flush() []byte {
	if len(r.buf) == 0 {
		return nil
	}
	return r.emit(nil)
}

func (r *RXStream) emit(out []byte) []byte {
	body := bytes.TrimRight(r.buf, "\r\n")
	term := r.buf[len(body):]
	if r.block.line(r.rs, body) {
		if len(body) > 0 {
			out = append(out, r.rs.repl...)
		}
	} else {
		out = append(out, r.rs.Redact(body, r.t)...)
	}
	out = append(out, term...)
	r.buf = r.buf[:0]
	return out
}
