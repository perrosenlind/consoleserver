// Package trigger inspects console output and Syslog for literal/regex
// conditions and runs actions (§40, §41).
package trigger

import (
	"fmt"
	"path"
	"regexp"
	"regexp/syntax"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Limits (bounded resources, §92).
const (
	MaxTriggers        = 256
	MaxPatternLen      = 1024
	MaxActions         = 8
	MaxWindowLines     = 32
	MaxScopeEntries    = 64
	MaxRateLimitPer    = 24 * time.Hour
	maxRegexProgramLen = 20000 // compiled program size (instructions)
)

// SourceKind is what a trigger inspects.
type SourceKind string

const (
	SourceConsole SourceKind = "console"
	SourceSyslog  SourceKind = "syslog"
)

// MatchType is literal or regex.
type MatchType string

const (
	MatchLiteral MatchType = "literal"
	MatchRegex   MatchType = "regex"
)

// Condition describes what to look for.
type Condition struct {
	Type            MatchType `json:"type"`
	Pattern         string    `json:"pattern"`
	CaseInsensitive bool      `json:"case_insensitive,omitempty"`
	// WindowLines > 1 matches against the last N lines joined with "\n"
	// (multi-line patterns). A match must touch the newest line, so a
	// window fires once per occurrence.
	WindowLines int `json:"window_lines,omitempty"`
	// VendorCategory, if set (e.g. "kernel_panic"), additionally evaluates
	// vendor-provided patterns of that category for the session's vendor.
	VendorCategory string `json:"vendor_category,omitempty"`
}

// Scope restricts where a trigger applies. Empty lists mean "any". Entries
// support path.Match globs ("FGT-*").
type Scope struct {
	SessionIDs  []string `json:"session_ids,omitempty"`
	AdapterIDs  []string `json:"adapter_ids,omitempty"`
	DeviceIDs   []string `json:"device_ids,omitempty"`
	Groups      []string `json:"groups,omitempty"`
	Vendors     []string `json:"vendors,omitempty"`
	SyslogHosts []string `json:"syslog_hosts,omitempty"`
	// MaxSyslogSeverity filters syslog messages: only severity <= value
	// (0 emerg .. 7 debug). nil = all.
	MaxSyslogSeverity *int `json:"max_syslog_severity,omitempty"`
}

// Limits control how often a trigger fires per scope key (session or
// syslog host).
type Limits struct {
	// Debounce coalesces bursts: a match within Debounce of the previous
	// match (fired or not) is suppressed.
	Debounce contracts.Duration `json:"debounce,omitempty"`
	// Cooldown is the minimum time between two firings.
	Cooldown contracts.Duration `json:"cooldown,omitempty"`
	// RateMax firings per RatePer window (0 = unlimited).
	RateMax int                `json:"rate_max,omitempty"`
	RatePer contracts.Duration `json:"rate_per,omitempty"`
}

// ActionSpec configures one action. Params are action specific (see API.md).
type ActionSpec struct {
	Type   string         `json:"type"`
	Params map[string]any `json:"params,omitempty"`
}

// Trigger is a stored trigger definition.
type Trigger struct {
	ID          string       `json:"id"`
	Name        string       `json:"name"`
	Description string       `json:"description,omitempty"`
	Enabled     bool         `json:"enabled"`
	Builtin     bool         `json:"builtin,omitempty"`
	Sources     []SourceKind `json:"sources"`
	Condition   Condition    `json:"condition"`
	Scope       Scope        `json:"scope"`
	Limits      Limits       `json:"limits"`
	Severity    string       `json:"severity"`
	Actions     []ActionSpec `json:"actions"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
}

// Stats are runtime counters for one trigger.
type Stats struct {
	Matches    uint64    `json:"matches"`
	Fired      uint64    `json:"fired"`
	Suppressed uint64    `json:"suppressed"`
	ActionErrs uint64    `json:"action_errors"`
	LastFired  time.Time `json:"last_fired,omitempty"`
}

// TriggerView is a trigger with its stats (API representation).
type TriggerView struct {
	Trigger
	Stats Stats `json:"stats"`
}

func (t *Trigger) hasSource(k SourceKind) bool {
	for _, s := range t.Sources {
		if s == k {
			return true
		}
	}
	return false
}

// matcher is a compiled condition.
type matcher struct {
	re      *regexp.Regexp
	literal string
	fold    bool
}

func compileCondition(c Condition) (*matcher, error) {
	if c.Pattern == "" {
		return nil, fmt.Errorf("condition.pattern required")
	}
	if len(c.Pattern) > MaxPatternLen {
		return nil, fmt.Errorf("condition.pattern longer than %d bytes", MaxPatternLen)
	}
	switch c.Type {
	case MatchLiteral, "":
		if c.WindowLines > 1 {
			// literals inside a window are compiled as quoted regex
			return compileRegex(regexp.QuoteMeta(c.Pattern), c.CaseInsensitive)
		}
		m := &matcher{literal: c.Pattern, fold: c.CaseInsensitive}
		if m.fold {
			m.literal = strings.ToLower(m.literal)
		}
		return m, nil
	case MatchRegex:
		return compileRegex(c.Pattern, c.CaseInsensitive)
	default:
		return nil, fmt.Errorf("condition.type must be literal or regex")
	}
}

func compileRegex(p string, fold bool) (*matcher, error) {
	if fold {
		p = "(?i)" + p
	}
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, fmt.Errorf("invalid regex: %v", err)
	}
	// RE2 guarantees linear time; additionally cap program size so huge
	// counted repetitions cannot blow up memory/CPU per line.
	if len(re.String()) > MaxPatternLen*2 || progSize(re) > maxRegexProgramLen {
		return nil, fmt.Errorf("regex too complex")
	}
	return &matcher{re: re}, nil
}

// progSize returns the compiled RE2 program length (instructions).
func progSize(re *regexp.Regexp) int {
	st, err := syntax.Parse(re.String(), syntax.Perl)
	if err != nil {
		return maxRegexProgramLen + 1
	}
	prog, err := syntax.Compile(st.Simplify())
	if err != nil {
		return maxRegexProgramLen + 1
	}
	return len(prog.Inst)
}

// Match returns the match and submatches for a single line or window.
func (m *matcher) match(s string) (matched string, groups []string, end int, ok bool) {
	if m.re == nil {
		hay := s
		if m.fold {
			hay = strings.ToLower(s)
		}
		i := strings.Index(hay, m.literal)
		if i < 0 {
			return "", nil, 0, false
		}
		return s[i : i+len(m.literal)], nil, i + len(m.literal), true
	}
	loc := m.re.FindStringSubmatchIndex(s)
	if loc == nil {
		return "", nil, 0, false
	}
	for i := 2; i+1 < len(loc); i += 2 {
		if loc[i] >= 0 {
			groups = append(groups, s[loc[i]:loc[i+1]])
		} else {
			groups = append(groups, "")
		}
	}
	return s[loc[0]:loc[1]], groups, loc[1], true
}

// lastMatch returns the last match ending after minEnd (windowed mode).
func (m *matcher) lastMatch(s string, minEnd int) (matched string, groups []string, ok bool) {
	if m.re == nil {
		mt, g, end, found := m.match(s)
		return mt, g, found && end > minEnd
	}
	all := m.re.FindAllStringSubmatchIndex(s, 64)
	for i := len(all) - 1; i >= 0; i-- {
		loc := all[i]
		if loc[1] <= minEnd {
			break
		}
		var g []string
		for j := 2; j+1 < len(loc); j += 2 {
			if loc[j] >= 0 {
				g = append(g, s[loc[j]:loc[j+1]])
			} else {
				g = append(g, "")
			}
		}
		return s[loc[0]:loc[1]], g, true
	}
	return "", nil, false
}

// Validate normalises and checks a trigger definition.
func (t *Trigger) Validate(actions map[string]Action) error {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		return fmt.Errorf("name required")
	}
	if len(t.Sources) == 0 {
		t.Sources = []SourceKind{SourceConsole}
	}
	for _, s := range t.Sources {
		if s != SourceConsole && s != SourceSyslog {
			return fmt.Errorf("unknown source %q", s)
		}
	}
	if t.Severity == "" {
		t.Severity = "warning"
	}
	switch t.Severity {
	case "debug", "info", "notice", "warning", "error", "critical":
	default:
		return fmt.Errorf("invalid severity %q", t.Severity)
	}
	if t.Condition.WindowLines < 0 || t.Condition.WindowLines > MaxWindowLines {
		return fmt.Errorf("condition.window_lines must be 0..%d", MaxWindowLines)
	}
	if _, err := compileCondition(t.Condition); err != nil {
		return err
	}
	sc := t.Scope
	for _, l := range [][]string{sc.SessionIDs, sc.AdapterIDs, sc.DeviceIDs, sc.Groups, sc.Vendors, sc.SyslogHosts} {
		if len(l) > MaxScopeEntries {
			return fmt.Errorf("scope lists are limited to %d entries", MaxScopeEntries)
		}
		for _, p := range l {
			if _, err := path.Match(p, ""); err != nil {
				return fmt.Errorf("invalid scope glob %q", p)
			}
		}
	}
	if sc.MaxSyslogSeverity != nil && (*sc.MaxSyslogSeverity < 0 || *sc.MaxSyslogSeverity > 7) {
		return fmt.Errorf("scope.max_syslog_severity must be 0..7")
	}
	l := t.Limits
	if l.Debounce < 0 || l.Cooldown < 0 || l.RateMax < 0 || l.RatePer < 0 {
		return fmt.Errorf("limits must not be negative")
	}
	if l.RateMax > 0 && (l.RatePer <= 0 || time.Duration(l.RatePer) > MaxRateLimitPer) {
		return fmt.Errorf("limits.rate_per must be in (0, 24h] when rate_max is set")
	}
	if l.RateMax > 1000 {
		return fmt.Errorf("limits.rate_max must be <= 1000")
	}
	if len(t.Actions) > MaxActions {
		return fmt.Errorf("at most %d actions", MaxActions)
	}
	for _, a := range t.Actions {
		act, ok := actions[a.Type]
		if !ok {
			return fmt.Errorf("unknown or unavailable action %q", a.Type)
		}
		if v, ok := act.(ActionValidator); ok {
			if err := v.Validate(a.Params); err != nil {
				return fmt.Errorf("action %s: %v", a.Type, err)
			}
		}
	}
	return nil
}

func globAny(patterns []string, v string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(p, v); ok {
			return true
		}
	}
	return false
}

func globAnyOf(patterns, values []string) bool {
	for _, v := range values {
		if globAny(patterns, v) {
			return true
		}
	}
	return false
}
