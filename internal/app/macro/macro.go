// Package macro implements expect-like console macros: send text, sleep,
// wait for literal/regex output, branch on one of several patterns, capture
// variables, and fail. Macros run against a contracts.Broker session through a
// non-interactive attachment; all TX is tagged with the configured Source
// (MACRO by default, WORKFLOW inside workflows).
package macro

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/expr"
	"github.com/perrosenlind/consoleserver/internal/app/workflow/docdecode"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Op is a macro step operation.
type Op string

const (
	OpSend      Op = "send"       // send text (template), optionally followed by the newline sequence
	OpSleep     Op = "sleep"      // wait a fixed duration (output keeps being collected)
	OpWaitFor   Op = "wait_for"   // wait for a literal or regex in the output
	OpExpectAny Op = "expect_any" // wait for the first of several patterns and act on it
	OpSetVar    Op = "set_var"    // set a variable from the last match capture or a template
	OpFail      Op = "fail"       // fail the macro with a message
	OpGoto      Op = "goto"       // jump to a label
)

// Case actions for expect_any.
const (
	ActionContinue = "continue" // proceed with the next step (default)
	ActionGoto     = "goto"     // jump to Case.Goto
	ActionFail     = "fail"     // fail with Case.Message
	ActionSend     = "send"     // send Case.Send and wait again in the same expect_any (e.g. pagers)
)

// Limits.
const (
	MaxSteps             = 256
	DefaultMatchBuffer   = 64 << 10
	DefaultTranscriptMax = 256 << 10
	DefaultTimeout       = 30 * time.Second
	DefaultMaxDuration   = 10 * time.Minute
	DefaultMaxTransition = 1000
	maxVarLen            = 4096
)

// Macro is a stored, reusable expect-like script.
type Macro struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Vendor associates the macro with a vendor profile id (e.g. "fortinet").
	// Empty means vendor-neutral. Runs against a device of a different known
	// vendor are refused.
	Vendor string `json:"vendor,omitempty"`
	// Newline appended by send steps; default "\r" (what a terminal's Enter sends).
	Newline string `json:"newline,omitempty"`
	// DefaultTimeout for wait_for/expect_any steps without their own; default 30s.
	DefaultTimeout contracts.Duration `json:"default_timeout,omitempty"`
	// MaxDuration caps the whole run; default 10m.
	MaxDuration contracts.Duration `json:"max_duration,omitempty"`
	// Vars are default variable values (overridable per run).
	Vars  map[string]string `json:"vars,omitempty"`
	Steps []Step            `json:"steps"`
}

// Step is one macro instruction. Text fields are expr templates evaluated
// against {"vars": <vars>, "inputs": <run inputs>}.
type Step struct {
	Label string `json:"label,omitempty"` // goto target
	Op    Op     `json:"op"`

	// send
	Text    string `json:"text,omitempty"`
	Newline *bool  `json:"newline,omitempty"` // append Macro.Newline; default true
	Secret  bool   `json:"secret,omitempty"`  // mask the sent text in the transcript

	// sleep
	Duration contracts.Duration `json:"duration,omitempty"`

	// wait_for (and capture target for wait_for)
	Pattern   string             `json:"pattern,omitempty"`
	Regex     bool               `json:"regex,omitempty"`
	Timeout   contracts.Duration `json:"timeout,omitempty"`
	OnTimeout string             `json:"on_timeout,omitempty"` // fail (default) | continue | goto:<label>

	// expect_any
	Cases []Case `json:"cases,omitempty"`

	// set_var / capture
	Var   string `json:"var,omitempty"`   // variable name to set
	Group string `json:"group,omitempty"` // capture group number or name; default 1 (or 0 without groups)
	Value string `json:"value,omitempty"` // set_var: template value (instead of a capture)

	// fail / goto
	Message string `json:"message,omitempty"`
	Goto    string `json:"goto,omitempty"`
}

// Case is one alternative of an expect_any step.
type Case struct {
	Pattern string `json:"pattern"`
	Regex   bool   `json:"regex,omitempty"`
	Action  string `json:"action,omitempty"`
	Goto    string `json:"goto,omitempty"`
	Send    string `json:"send,omitempty"`
	Message string `json:"message,omitempty"`
	Var     string `json:"var,omitempty"`
	Group   string `json:"group,omitempty"`
}

// Parse decodes a macro from JSON or YAML and validates it.
func Parse(data []byte) (*Macro, error) {
	var m Macro
	if err := docdecode.Decode(data, &m); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

var varName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// ValidationError lists every problem found in a macro.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	return "invalid macro: " + strings.Join(e.Problems, "; ")
}

// Validate checks the macro statically.
func (m *Macro) Validate() error {
	var probs []string
	add := func(i int, f string, a ...any) {
		probs = append(probs, fmt.Sprintf("step %d: ", i)+fmt.Sprintf(f, a...))
	}
	if len(m.Steps) == 0 {
		probs = append(probs, "no steps")
	}
	if len(m.Steps) > MaxSteps {
		probs = append(probs, fmt.Sprintf("more than %d steps", MaxSteps))
	}
	if m.DefaultTimeout < 0 || m.MaxDuration < 0 {
		probs = append(probs, "negative timeout")
	}
	for k := range m.Vars {
		if !varName.MatchString(k) {
			probs = append(probs, fmt.Sprintf("bad variable name %q", k))
		}
	}
	labels := map[string]int{}
	for i, s := range m.Steps {
		if s.Label == "" {
			continue
		}
		if _, dup := labels[s.Label]; dup {
			add(i, "duplicate label %q", s.Label)
		}
		labels[s.Label] = i
	}
	checkLabel := func(i int, l string) {
		if _, ok := labels[l]; !ok {
			add(i, "unknown label %q", l)
		}
	}
	checkTmpl := func(i int, s string) {
		if _, err := expr.CompileTemplate(s); err != nil {
			add(i, "template: %v", err)
		}
	}
	checkPattern := func(i int, p string, re bool, group string) {
		if p == "" {
			add(i, "empty pattern")
			return
		}
		checkTmpl(i, p)
		if re && !strings.Contains(p, "${") {
			r, err := regexp.Compile(p)
			if err != nil {
				add(i, "regex: %v", err)
				return
			}
			if group != "" {
				if _, err := groupIndex(r, group); err != nil {
					add(i, "%v", err)
				}
			}
		}
	}
	checkVar := func(i int, v string) {
		if v != "" && !varName.MatchString(v) {
			add(i, "bad variable name %q", v)
		}
	}
	for i, s := range m.Steps {
		if s.Timeout < 0 || s.Duration < 0 {
			add(i, "negative duration")
		}
		switch s.Op {
		case OpSend:
			checkTmpl(i, s.Text)
		case OpSleep:
			if s.Duration <= 0 {
				add(i, "sleep needs a positive duration")
			}
		case OpWaitFor:
			checkPattern(i, s.Pattern, s.Regex, s.Group)
			checkVar(i, s.Var)
			checkOnTimeout(i, s.OnTimeout, add, checkLabel)
		case OpExpectAny:
			if len(s.Cases) == 0 {
				add(i, "expect_any needs cases")
			}
			for _, c := range s.Cases {
				checkPattern(i, c.Pattern, c.Regex, c.Group)
				checkVar(i, c.Var)
				switch c.Action {
				case "", ActionContinue, ActionFail:
				case ActionGoto:
					checkLabel(i, c.Goto)
				case ActionSend:
					checkTmpl(i, c.Send)
				default:
					add(i, "unknown case action %q", c.Action)
				}
			}
			checkOnTimeout(i, s.OnTimeout, add, checkLabel)
		case OpSetVar:
			if !varName.MatchString(s.Var) {
				add(i, "set_var needs a valid var")
			}
			checkTmpl(i, s.Value)
		case OpFail:
			checkTmpl(i, s.Message)
		case OpGoto:
			checkLabel(i, s.Goto)
		default:
			add(i, "unknown op %q", s.Op)
		}
	}
	if len(probs) > 0 {
		return &ValidationError{Problems: probs}
	}
	return nil
}

func checkOnTimeout(i int, v string, add func(int, string, ...any), checkLabel func(int, string)) {
	switch {
	case v == "", v == "fail", v == "continue":
	case strings.HasPrefix(v, "goto:"):
		checkLabel(i, strings.TrimPrefix(v, "goto:"))
	default:
		add(i, "bad on_timeout %q", v)
	}
}

func groupIndex(re *regexp.Regexp, group string) (int, error) {
	if group == "" {
		if re.NumSubexp() == 0 {
			return 0, nil
		}
		return 1, nil
	}
	if n, err := strconv.Atoi(group); err == nil {
		if n < 0 || n > re.NumSubexp() {
			return 0, fmt.Errorf("no capture group %d", n)
		}
		return n, nil
	}
	if n := re.SubexpIndex(group); n >= 0 {
		return n, nil
	}
	return 0, fmt.Errorf("no capture group %q", group)
}

// Errors returned by Run.
var (
	ErrTimeout        = errors.New("macro: timed out waiting for output")
	ErrFailed         = errors.New("macro: failed")
	ErrVendorMismatch = errors.New("macro: vendor mismatch")
	ErrSessionClosed  = errors.New("macro: session closed")
	ErrApprovalDenied = errors.New("macro: approval denied")
	ErrTooManySteps   = errors.New("macro: transition limit exceeded")
)

// SentCommands returns the send texts (rendered when possible) of the macro
// in step order, for dry-run previews. Unrenderable templates are returned
// raw with unresolved=true.
func (m *Macro) SentCommands(env expr.Env) []PreviewCommand {
	var out []PreviewCommand
	add := func(i int, src string, secret bool) {
		pc := PreviewCommand{Step: i, Template: src, Secret: secret}
		if s, err := expr.RenderString(src, env); err == nil {
			pc.Text = s
		} else {
			pc.Text, pc.Unresolved = src, true
		}
		out = append(out, pc)
	}
	for i, s := range m.Steps {
		switch s.Op {
		case OpSend:
			add(i, s.Text, s.Secret)
		case OpExpectAny:
			for _, c := range s.Cases {
				if c.Action == ActionSend {
					add(i, c.Send, false)
				}
			}
		}
	}
	return out
}

// PreviewCommand is a command a macro would send.
type PreviewCommand struct {
	Step       int    `json:"step"`
	Template   string `json:"template"`
	Text       string `json:"text"`
	Unresolved bool   `json:"unresolved,omitempty"`
	Secret     bool   `json:"secret,omitempty"`
}
