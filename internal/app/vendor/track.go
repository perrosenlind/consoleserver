package vendor

import (
	"regexp"
	"strings"
	"sync"
)

// Lightweight, perpetual prompt tracking (no evidence accumulation): the
// inventory runtime keeps one PromptTracker per session after the full
// fingerprint has settled, to notice renames, resets and swapped equipment.

// PromptMatch is one vendor whose prompt rules match a line.
type PromptMatch struct {
	Vendor   string
	Platform string
	Hostname string
}

// genericPrompt matches "<host>( (mode))? ?[#>$]" on a line stripped of trailing blanks.
var genericPrompt = regexp.MustCompile(`^([A-Za-z0-9][\w.-]*)(?: ?\([^)]*\))? ?[#>$]$`)

// GenericPromptHostname extracts the host name from a bare prompt line such as
// "DC-FW01 #", "SW1(config)#" or "host $". ok is false for anything else.
func GenericPromptHostname(line string) (string, bool) {
	m := genericPrompt.FindStringSubmatch(strings.TrimRight(line, " \t"))
	if m == nil || len(m[1]) > maxFieldLen {
		return "", false
	}
	return m[1], true
}

// MatchPrompts evaluates the prompt rules of every vendor against line (the
// unterminated tail of the output) and returns one entry per matching vendor.
// Only prompt rules run; the cost is a few dozen anchored regexes.
func (r *Registry) MatchPrompts(line string) []PromptMatch {
	if line == "" || len(line) > 512 {
		return nil
	}
	lower := strings.ToLower(line)
	var out []PromptMatch
	seen := map[int]int{} // vendor index -> out index
	hi := fieldIndex(FieldHostname)
	for _, rule := range r.fp.tailRule {
		if rule.lit != "" {
			if rule.litFold {
				if !strings.Contains(lower, rule.lit) {
					continue
				}
			} else if !strings.Contains(line, rule.lit) {
				continue
			}
		}
		m := rule.re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		host := ""
		if ci := rule.capIdx[hi]; ci > 0 && ci < len(m) {
			host = rule.mapValue(FieldHostname, m[ci])
		}
		if i, ok := seen[rule.vendor]; ok {
			if out[i].Hostname == "" {
				out[i].Hostname = host
			}
			continue
		}
		seen[rule.vendor] = len(out)
		pm := PromptMatch{Vendor: r.fp.vendors[rule.vendor].ID, Hostname: host}
		if rule.platform >= 0 {
			pm.Platform = r.fp.vendors[rule.vendor].Platforms[rule.platform].ID
		}
		out = append(out, pm)
	}
	return out
}

// PromptHostname returns the host name captured by vendorID's prompt rules
// from line, falling back to the generic prompt shape.
func (r *Registry) PromptHostname(vendorID, line string) (string, bool) {
	if vendorID != "" {
		for _, m := range r.MatchPrompts(line) {
			if m.Vendor == vendorID && m.Hostname != "" {
				return m.Hostname, true
			}
		}
	}
	return GenericPromptHostname(line)
}

// bootMarkers are lower-case fragments of lines printed while equipment
// (re)boots; they are deliberately vendor independent.
var bootMarkers = []string{
	"u-boot", "bootrom", "boot rom", "rommon", "starting kernel", "booting",
	"reading boot image", "initializing firewall", "system bootstrap",
	"system is starting", "system restart", "restarting system", "the system is going down",
}

const (
	trackMaxLine = 256 // longer lines are neither prompts nor boot lines
	bootMaxLine  = 200
)

// PromptTracker keeps only the unterminated tail line of an output stream, a
// completed-line counter and a boot-marker flag: O(1) memory, linear time.
type PromptTracker struct {
	mu       sync.Mutex
	line     []byte
	overflow bool
	esc      escState
	lines    uint64
	boot     bool
}

// NewPromptTracker returns an empty tracker.
func NewPromptTracker() *PromptTracker {
	return &PromptTracker{line: make([]byte, 0, 128)}
}

// Write consumes RX bytes; it never blocks and never fails.
func (t *PromptTracker) Write(p []byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, c := range p {
		if !t.esc.printable(c) {
			continue
		}
		switch {
		case c == '\n' || c == '\r':
			t.endLine()
		case c == '\b' || c == 0x7f:
			if len(t.line) > 0 {
				t.line = t.line[:len(t.line)-1]
			}
		case c == '\t':
			t.push(' ')
		case c < 0x20:
		default:
			t.push(c)
		}
	}
}

func (t *PromptTracker) push(c byte) {
	if t.overflow {
		return
	}
	if len(t.line) >= trackMaxLine {
		t.overflow, t.line = true, t.line[:0]
		return
	}
	t.line = append(t.line, c)
}

func (t *PromptTracker) endLine() {
	if t.overflow {
		t.overflow = false
		return
	}
	if len(t.line) == 0 {
		return
	}
	t.lines++
	if len(t.line) <= bootMaxLine && !t.boot {
		l := strings.ToLower(string(t.line))
		for _, m := range bootMarkers {
			if strings.Contains(l, m) {
				t.boot = true
				break
			}
		}
	}
	t.line = t.line[:0]
}

// Snapshot returns the current unterminated line, the number of completed
// non-empty lines so far and whether a boot marker was seen since the last
// Snapshot (the flag is cleared).
func (t *PromptTracker) Snapshot() (tail string, lines uint64, boot bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	boot, t.boot = t.boot, false
	if t.overflow {
		return "", t.lines, boot
	}
	return string(t.line), t.lines, boot
}

// Reset forgets the tail and the boot flag.
func (t *PromptTracker) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.line, t.overflow, t.esc, t.boot = t.line[:0], false, escState{}, false
}
