package configmgmt

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// MaxLineBytes bounds a single captured line (certificates are multi-line,
// so 1 MiB is generous); longer lines invalidate the capture.
const MaxLineBytes = 1 << 20

// echoSearchLines bounds how many leading lines are held while looking for the
// command echo.
const echoSearchLines = 32

// trailingHold bounds how many trailing blank/prompt lines are held back.
const trailingHold = 64

var ansiRE = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]|\x1b[()][0-9A-Za-z]`)

// StripANSI removes ANSI/VT100 escape sequences.
func StripANSI(s string) string {
	if !strings.ContainsRune(s, 0x1b) {
		return s
	}
	return ansiRE.ReplaceAllString(s, "")
}

// renderLine emulates a terminal line: '\r' returns the cursor to column 0,
// '\b' moves it one cell left, printable runes overwrite at the cursor. Other
// control characters are dropped. Input must not contain '\n'.
func renderLine(s string) string {
	if !strings.ContainsAny(s, "\r\b") && !hasControl(s) {
		return s
	}
	// Trailing CRs are just line endings.
	s = strings.TrimRight(s, "\r")
	if !strings.ContainsAny(s, "\r\b") {
		return dropControl(s)
	}
	buf := make([]rune, 0, len(s))
	cur := 0
	moved := false
	for _, r := range s {
		switch {
		case r == '\r':
			cur, moved = 0, true
		case r == '\b':
			if cur > 0 {
				cur--
			}
			moved = true
		case r == '\t' || r >= 0x20 && r != 0x7f:
			if cur < len(buf) {
				buf[cur] = r
			} else {
				buf = append(buf, r)
			}
			cur++
		}
	}
	out := string(buf)
	if moved {
		out = strings.TrimRight(out, " ")
	}
	return out
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 && c != '\t' || c == 0x7f {
			return true
		}
	}
	return false
}

func dropControl(s string) string {
	if !hasControl(s) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if r == '\t' || r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// CleanLine normalizes one raw terminal line: ANSI removed, CR/backspace
// rendered, invalid UTF-8 replaced.
func CleanLine(raw string) string {
	s := StripANSI(raw)
	s = renderLine(s)
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	return s
}

// StripResult describes a cleaned capture.
type StripResult struct {
	Lines      int    `json:"lines"`       // lines written
	Bytes      int64  `json:"bytes"`       // bytes written
	SHA256     string `json:"sha256"`      // of the written output
	EchoFound  bool   `json:"echo_found"`  // command echo located and removed
	ValidMatch bool   `json:"valid_match"` // ValidPattern matched a line
	ErrorLine  string `json:"error_line,omitempty"`
	Dropped    int    `json:"dropped"` // noise lines removed
}

// Strip streams raw captured terminal output from r, removes terminal noise
// (command echo, prompts, pager prompts with their erase sequences, ANSI,
// CR/CRLF, backspaces, vendor noise lines) and writes LF-terminated
// configuration text to w. Memory use is bounded by MaxLineBytes.
func Strip(r io.Reader, w io.Writer, p *compiled, command string) (StripResult, error) {
	s := &stripper{p: p, cmd: strings.TrimSpace(command), w: w, h: sha256.New(), seekEcho: command != ""}
	s.started = p.start == nil
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := readLine(br)
		if len(line) > 0 || err == nil {
			if werr := s.line(line); werr != nil {
				return s.res, werr
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return s.res, err
		}
	}
	if err := s.finish(); err != nil {
		return s.res, err
	}
	s.res.SHA256 = hex.EncodeToString(s.h.Sum(nil))
	return s.res, nil
}

var errLineTooLong = contracts.Errf(contracts.ErrResourceLimit, "captured line exceeds 1 MiB")

// readLine returns the next line without its '\n'. Lines longer than
// MaxLineBytes return errLineTooLong.
func readLine(br *bufio.Reader) (string, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > MaxLineBytes+1 {
			return "", errLineTooLong
		}
		buf = append(buf, frag...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil {
			return string(buf), err
		}
		return string(buf[:len(buf)-1]), nil
	}
}

type stripper struct {
	p        *compiled
	cmd      string
	w        io.Writer
	h        hash.Hash
	res      StripResult
	seekEcho bool
	echoBuf  []string // bounded by echoSearchLines
	started  bool
	ended    bool
	leading  bool // at least one content line written
	hold     []string
}

func (s *stripper) line(raw string) error {
	ln := CleanLine(raw)
	if s.p.pager != nil && s.p.pager.MatchString(ln) {
		ln = renderLine(s.p.pager.ReplaceAllString(ln, ""))
		ln = strings.TrimRight(ln, " ")
		if strings.TrimSpace(ln) == "" {
			s.res.Dropped++
			return nil
		}
	}
	if s.res.ErrorLine == "" {
		if el, bad := s.p.errorLine(ln); bad {
			s.res.ErrorLine = el
		}
	}
	if s.seekEcho {
		if strings.Contains(ln, s.cmd) {
			s.res.EchoFound = true
			s.res.Dropped += len(s.echoBuf) + 1
			s.echoBuf, s.seekEcho = nil, false
			return nil
		}
		s.echoBuf = append(s.echoBuf, ln)
		if len(s.echoBuf) < echoSearchLines {
			return nil
		}
		// No echo found: treat everything as content.
		buf := s.echoBuf
		s.echoBuf, s.seekEcho = nil, false
		for _, b := range buf {
			if err := s.content(b); err != nil {
				return err
			}
		}
		return nil
	}
	return s.content(ln)
}

func (s *stripper) content(ln string) error {
	if s.ended {
		s.res.Dropped++
		return nil
	}
	if !s.started {
		if s.p.start.MatchString(ln) {
			s.started = true
			if !s.p.Capture.IncludeStart {
				s.res.Dropped++
				return nil
			}
		} else {
			s.res.Dropped++
			return nil
		}
	}
	for _, re := range s.p.noise {
		if re.MatchString(ln) {
			s.res.Dropped++
			return nil
		}
	}
	if s.p.end != nil && s.p.end.MatchString(ln) {
		s.ended = true
		if !s.p.Capture.IncludeEnd {
			s.res.Dropped++
			return nil
		}
		if err := s.flushHold(); err != nil {
			return err
		}
		return s.emit(ln)
	}
	trimmed := strings.TrimSpace(ln)
	if trimmed == "" || s.p.prompt.MatchString(ln) {
		if !s.leading {
			s.res.Dropped++
			return nil
		}
		if len(s.hold) >= trailingHold {
			if err := s.flushHold(); err != nil {
				return err
			}
		}
		s.hold = append(s.hold, ln)
		return nil
	}
	if err := s.flushHold(); err != nil {
		return err
	}
	return s.emit(ln)
}

func (s *stripper) flushHold() error {
	for _, h := range s.hold {
		if err := s.write(h); err != nil {
			return err
		}
	}
	s.hold = s.hold[:0]
	return nil
}

func (s *stripper) emit(ln string) error {
	s.leading = true
	if s.p.valid != nil && !s.res.ValidMatch && s.p.valid.MatchString(ln) {
		s.res.ValidMatch = true
	}
	return s.write(ln)
}

func (s *stripper) write(ln string) error {
	b := []byte(ln + "\n")
	if _, err := s.w.Write(b); err != nil {
		return err
	}
	_, _ = s.h.Write(b)
	s.res.Lines++
	s.res.Bytes += int64(len(b))
	return nil
}

func (s *stripper) finish() error {
	if s.seekEcho {
		buf := s.echoBuf
		s.echoBuf, s.seekEcho = nil, false
		for _, b := range buf {
			if err := s.content(b); err != nil {
				return err
			}
		}
	}
	// Held trailing lines are blank or prompt lines at EOF: drop them.
	s.res.Dropped += len(s.hold)
	s.hold = nil
	if s.p.valid == nil {
		s.res.ValidMatch = s.res.Lines > 0
	}
	return nil
}

// validate checks a stripped capture against the procedure.
func (r StripResult) validate(p *compiled) error {
	switch {
	case r.ErrorLine != "":
		return contracts.Errf(contracts.ErrInvalid, "capture output contains a CLI error: "+r.ErrorLine)
	case r.Lines == 0:
		return contracts.Errf(contracts.ErrInvalid, "capture is empty")
	case !r.ValidMatch:
		return contracts.Errf(contracts.ErrInvalid, "capture does not look like a "+p.Vendor+" configuration")
	case p.Capture.MinLines > 0 && r.Lines < p.Capture.MinLines:
		return contracts.Errf(contracts.ErrInvalid, "capture is too short")
	}
	return nil
}
