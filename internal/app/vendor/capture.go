package vendor

import (
	"fmt"
	"regexp"
	"strings"
)

func (cp *CaptureProcedure) compile() error {
	var errs []string
	comp := func(what, pat string) *regexp.Regexp {
		if pat == "" {
			return nil
		}
		re, err := regexp.Compile(pat)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", what, err))
		}
		return re
	}
	comp("prompt", cp.Prompt)
	cp.startRe = comp("start_marker", cp.StartMarker)
	cp.endRe = comp("end_marker", cp.EndMarker)
	cp.stripRe = cp.stripRe[:0:0]
	for _, s := range cp.Strip {
		if re := comp("strip", s); re != nil {
			cp.stripRe = append(cp.stripRe, re)
		}
	}
	comp("deploy.config_prompt", cp.Deploy.ConfigPrompt)
	for _, s := range cp.Deploy.ErrorPatterns {
		comp("deploy.error_patterns", s)
	}
	for _, s := range cp.Deploy.VerifyPrompts {
		comp("deploy.verify_prompts", s)
	}
	for k := range cp.Deploy.Confirm {
		comp("deploy.confirm", k)
	}
	if len(errs) > 0 {
		return fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return nil
}

// CaptureProcedure returns the procedure for vendor/platform: the first one
// listing the platform, else the first without platforms (vendor default).
func (r *Registry) CaptureProcedure(vendor, platform string) (CaptureProcedure, bool) {
	p, ok := r.profiles[vendor]
	if !ok {
		return CaptureProcedure{}, false
	}
	var fallback *CaptureProcedure
	for i := range p.Capture.Procedures {
		cp := &p.Capture.Procedures[i]
		if platform != "" && contains(cp.Platforms, platform) {
			return *cp, true
		}
		if len(cp.Platforms) == 0 && fallback == nil {
			fallback = cp
		}
	}
	if fallback == nil && platform == "" && len(p.Capture.Procedures) > 0 {
		fallback = &p.Capture.Procedures[0]
	}
	if fallback == nil {
		return CaptureProcedure{}, false
	}
	return *fallback, true
}

// Extract turns raw captured terminal output into a clean configuration:
// terminal control sequences, CRs and backspaces are resolved, lines matching
// a strip pattern are dropped, and the text between the start and end markers
// is returned (the end marker is the last match). Missing markers mean
// "from the beginning" / "to the end".
func (cp *CaptureProcedure) Extract(raw string) string {
	if cp.startRe == nil && cp.StartMarker != "" || cp.endRe == nil && cp.EndMarker != "" || len(cp.stripRe) != len(cp.Strip) {
		if err := cp.compile(); err != nil {
			return ""
		}
	}
	lines := strings.Split(cleanTerminal(raw), "\n")
	kept := lines[:0]
	for _, l := range lines {
		l = strings.TrimRight(l, " \t")
		drop := false
		for _, re := range cp.stripRe {
			if re.MatchString(l) {
				drop = true
				break
			}
		}
		if !drop {
			kept = append(kept, l)
		}
	}
	start, end := 0, len(kept)
	if cp.startRe != nil {
		start = -1
		for i, l := range kept {
			if cp.startRe.MatchString(l) {
				start = i
				break
			}
		}
		if start < 0 {
			return ""
		}
		if !cp.IncludeMarkers {
			start++
		}
	}
	if cp.endRe != nil {
		for i := len(kept) - 1; i >= start; i-- {
			if cp.endRe.MatchString(kept[i]) {
				end = i
				if cp.IncludeMarkers {
					end++
				}
				break
			}
		}
	}
	if start > end {
		return ""
	}
	out := strings.Join(kept[start:end], "\n")
	out = strings.Trim(out, "\n")
	if out == "" {
		return ""
	}
	return out + "\n"
}

// cleanTerminal resolves ANSI escapes, backspaces and carriage returns into
// plain text lines separated by "\n". A bare CR (not followed by LF) returns
// to column 0 and subsequent text overwrites the line.
func cleanTerminal(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	var line []byte
	col := 0
	put := func(c byte) {
		if col < len(line) {
			line[col] = c
		} else {
			line = append(line, c)
		}
		col++
	}
	var st escState
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !st.printable(c) {
			continue
		}
		switch c {
		case '\n':
			out.Write(line)
			out.WriteByte('\n')
			line, col = line[:0], 0
		case '\r':
			if i+1 < len(s) && s[i+1] == '\n' {
				continue
			}
			col = 0
		case '\b':
			if col > 0 {
				col--
			}
		case '\t':
			put(' ')
		default:
			if c >= 0x20 {
				put(c)
			}
		}
	}
	out.Write(line)
	return out.String()
}

// escState is a minimal ANSI/VT escape sequence filter.
type escState struct {
	state byte // 0 normal, 1 after ESC, 2 CSI, 3 OSC/string, 4 string after ESC
}

// printable feeds c through the filter and reports whether c is ordinary text.
func (e *escState) printable(c byte) bool {
	switch e.state {
	case 0:
		if c == 0x1b {
			e.state = 1
			return false
		}
		if c == 0x9b { // 8-bit CSI
			e.state = 2
			return false
		}
		return true
	case 1:
		switch c {
		case '[':
			e.state = 2
		case ']', 'P', '_', '^', 'X':
			e.state = 3
		default:
			if c >= 0x20 && c <= 0x2f { // intermediate, e.g. ESC ( B
				return false
			}
			e.state = 0
		}
		return false
	case 2:
		if c >= 0x40 && c <= 0x7e {
			e.state = 0
		}
		return false
	case 3:
		if c == 0x07 {
			e.state = 0
		} else if c == 0x1b {
			e.state = 4
		}
		return false
	case 4:
		e.state = 0
		if c != '\\' {
			e.state = 3
		}
		return false
	}
	e.state = 0
	return true
}
