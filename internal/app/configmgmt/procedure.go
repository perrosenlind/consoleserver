// Package configmgmt implements configuration capture, preview, deployment,
// post-change verification and rollback (§62–§66) on top of contracts.Broker.
//
// Vendor knowledge is data: a Procedure describes how to talk to a device
// family. The vendor service supplies procedures through ProcedureProvider;
// this package ships built-in fallbacks for FortiGate, Cisco IOS and Junos.
package configmgmt

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Strategy is how a candidate configuration is applied (§63).
type Strategy string

const (
	// StrategyPaste sends the candidate verbatim, line by line, waiting for the
	// prompt after each line (FortiGate CLI blocks).
	StrategyPaste Strategy = "paste"
	// StrategyMerge wraps the candidate in a config-mode enter/exit pair
	// (Cisco "configure terminal" … "end").
	StrategyMerge Strategy = "merge"
	// StrategyReplace replaces the whole configuration (Junos "load override
	// terminal"); only vendors with a transactional replace support it.
	StrategyReplace Strategy = "replace"
	// StrategyCommit loads the candidate into a private candidate and commits
	// it with an automatic-revert timer (Junos "commit confirmed N").
	StrategyCommit Strategy = "commit"
)

func (s Strategy) valid() bool {
	switch s {
	case StrategyPaste, StrategyMerge, StrategyReplace, StrategyCommit:
		return true
	}
	return false
}

// Confirm is an interactive question the device may ask while a command runs
// (e.g. Cisco "Destination filename [x]?"). When the last output line matches
// Pattern, Response is sent (no line ending is appended).
type Confirm struct {
	Pattern  string `json:"pattern"`
	Response string `json:"response"`
}

// CaptureSpec describes how to read the running configuration (§62).
type CaptureSpec struct {
	PagingDisable []string `json:"paging_disable,omitempty"`
	PagingRestore []string `json:"paging_restore,omitempty"`
	Command       string   `json:"command"`
	// StartMarker / EndMarker are line regexes delimiting the configuration in
	// the command output. Empty = start after the command echo / end at the
	// final prompt.
	StartMarker  string `json:"start_marker,omitempty"`
	IncludeStart bool   `json:"include_start,omitempty"`
	EndMarker    string `json:"end_marker,omitempty"`
	IncludeEnd   bool   `json:"include_end,omitempty"`
	// NoisePatterns are line regexes removed from the captured output.
	NoisePatterns []string `json:"noise_patterns,omitempty"`
	// ValidPattern must match at least one line of a valid capture.
	ValidPattern string `json:"valid_pattern,omitempty"`
	// MinLines is the minimum number of non-empty lines of a valid capture.
	MinLines int `json:"min_lines,omitempty"`
}

// DeploySpec describes how candidates are applied (§63).
type DeploySpec struct {
	DefaultStrategy Strategy   `json:"default_strategy"`
	Strategies      []Strategy `json:"strategies"`
	// CommentPrefixes: candidate lines starting with these are not sent.
	CommentPrefixes []string `json:"comment_prefixes,omitempty"`
	// SkipPatterns: candidate lines matching these are not sent (e.g. Cisco
	// "Building configuration...", "end" when the strategy appends its own).
	SkipPatterns []string `json:"skip_patterns,omitempty"`
	// Merge: config mode enter/exit around the candidate.
	ConfigEnter []string `json:"config_enter,omitempty"`
	ConfigExit  []string `json:"config_exit,omitempty"`
	// Commit (transactional) strategy.
	CommitEnter     []string `json:"commit_enter,omitempty"`     // "configure private"
	LoadMerge       string   `json:"load_merge,omitempty"`       // "load merge terminal"
	LoadReplace     string   `json:"load_replace,omitempty"`     // "load override terminal"
	LoadEnd         string   `json:"load_end,omitempty"`         // "\x04" (Ctrl-D)
	Compare         string   `json:"compare,omitempty"`          // "show | compare"
	CommitConfirmed string   `json:"commit_confirmed,omitempty"` // "commit confirmed %d"
	CommitConfirm   []string `json:"commit_confirm,omitempty"`   // after verification: "commit", "exit"
	CommitDiscard   []string `json:"commit_discard,omitempty"`   // nothing committed: "rollback 0", "exit"
	CommitOK        string   `json:"commit_ok,omitempty"`        // regex: "commit complete"
	ConfirmMinutes  int      `json:"confirm_minutes,omitempty"`  // default N for commit confirmed
	SaveCommands    []string `json:"save_commands,omitempty"`    // persist after success (opt-in)
	// Checkpoint commands store an on-device copy of the running config before
	// the change so vendor rollback can use it (Cisco "copy run flash:").
	Checkpoint []string `json:"checkpoint,omitempty"`
}

// RollbackSpec describes the vendor-native rollback path (§66).
type RollbackSpec struct {
	// Commands restore the pre-change configuration natively (Junos
	// "rollback 1"/"commit", Cisco "configure replace flash:… force").
	Commands []string `json:"commands,omitempty"`
	// RequiresCheckpoint: Commands only work if DeploySpec.Checkpoint ran.
	RequiresCheckpoint bool `json:"requires_checkpoint,omitempty"`
	// OKPattern must match the rollback output for it to count as success.
	OKPattern string `json:"ok_pattern,omitempty"`
	// Generic: re-send the pre-change backup with this strategy when no native
	// rollback applies. Empty = deploy default strategy.
	GenericStrategy Strategy `json:"generic_strategy,omitempty"`
}

// Procedure is the vendor-defined capture/deploy/rollback recipe.
type Procedure struct {
	Vendor   string `json:"vendor"`
	Platform string `json:"platform,omitempty"`
	// Prompt matches a whole prompt line in any mode (exec and config).
	Prompt string `json:"prompt"`
	// LineEnding appended to every line sent; default "\r".
	LineEnding string `json:"line_ending,omitempty"`
	// PagerPattern matches a pager prompt (--More--); PagerResponse continues.
	PagerPattern  string    `json:"pager_pattern,omitempty"`
	PagerResponse string    `json:"pager_response,omitempty"`
	Confirms      []Confirm `json:"confirms,omitempty"`
	// ErrorPatterns are line regexes for CLI errors; a match stops a deploy and
	// invalidates a capture.
	ErrorPatterns []string `json:"error_patterns,omitempty"`
	// AbortSequence interrupts a running command (Ctrl-C).
	AbortSequence string `json:"abort_sequence,omitempty"`

	Capture  CaptureSpec  `json:"capture"`
	Deploy   DeploySpec   `json:"deploy"`
	Rollback RollbackSpec `json:"rollback"`
}

// ProcedureProvider resolves the procedure for a vendor/platform. The vendor
// service implements it from vendor profiles (§23); Builtins is the fallback.
// Implementations return a *contracts.Error with ErrNotFound when unknown.
type ProcedureProvider interface {
	Procedure(ctx context.Context, vendor, platform string) (Procedure, error)
}

// ChainProviders tries providers in order, skipping not_found results.
func ChainProviders(ps ...ProcedureProvider) ProcedureProvider { return chain(ps) }

type chain []ProcedureProvider

func (c chain) Procedure(ctx context.Context, vendor, platform string) (Procedure, error) {
	for _, p := range c {
		if p == nil {
			continue
		}
		pr, err := p.Procedure(ctx, vendor, platform)
		if err == nil {
			return pr, nil
		}
		if ce, ok := asContractErr(err); ok && ce.Code == contracts.ErrNotFound {
			continue
		}
		return Procedure{}, err
	}
	return Procedure{}, contracts.Errf(contracts.ErrNotFound, fmt.Sprintf("no config procedure for vendor %q", vendor))
}

// Builtins returns the built-in fallback provider (FortiGate, Cisco IOS, Junos).
func Builtins() ProcedureProvider { return builtinProvider{} }

type builtinProvider struct{}

func (builtinProvider) Procedure(_ context.Context, vendor, platform string) (Procedure, error) {
	switch normalizeVendor(vendor) {
	case "fortinet":
		return FortiGateProcedure(), nil
	case "cisco":
		return CiscoIOSProcedure(), nil
	case "juniper":
		return JunosProcedure(), nil
	}
	return Procedure{}, contracts.Errf(contracts.ErrNotFound, fmt.Sprintf("no built-in config procedure for vendor %q", vendor))
}

func normalizeVendor(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	switch {
	case strings.HasPrefix(v, "fortinet"), strings.HasPrefix(v, "fortigate"), v == "fortios":
		return "fortinet"
	case strings.HasPrefix(v, "cisco"), v == "ios", v == "ios-xe":
		return "cisco"
	case strings.HasPrefix(v, "juniper"), v == "junos":
		return "juniper"
	}
	return v
}

// FortiGateProcedure is the built-in FortiOS recipe.
func FortiGateProcedure() Procedure {
	return Procedure{
		Vendor:        "fortinet",
		Platform:      "fortigate",
		Prompt:        `^[\w.-]+(?: \([\w.-]+\))? [#$] ?$`,
		PagerPattern:  `--More--`,
		PagerResponse: " ",
		Confirms: []Confirm{
			{Pattern: `Do you want to continue\? \(y/n\)\s*$`, Response: "y"},
		},
		ErrorPatterns: []string{
			`^Command fail\. Return code`,
			`^command parse error`,
			`^Unknown action`,
			`^entry not found in datasource`,
			`^value parse error`,
		},
		AbortSequence: "\x03",
		Capture: CaptureSpec{
			PagingDisable: []string{"config system console", "set output standard", "end"},
			Command:       "show full-configuration",
			NoisePatterns: []string{},
			ValidPattern:  `^(#config-version=|config )`,
			MinLines:      2,
		},
		Deploy: DeploySpec{
			DefaultStrategy: StrategyPaste,
			Strategies:      []Strategy{StrategyPaste},
			CommentPrefixes: []string{"#"},
		},
		Rollback: RollbackSpec{GenericStrategy: StrategyPaste},
	}
}

// CiscoIOSProcedure is the built-in Cisco IOS / IOS-XE recipe.
func CiscoIOSProcedure() Procedure {
	return Procedure{
		Vendor:        "cisco",
		Platform:      "ios",
		Prompt:        `^[\w.-]+(?:\([\w.-]+\))?[>#] ?$`,
		PagerPattern:  ` ?--More-- ?`,
		PagerResponse: " ",
		Confirms: []Confirm{
			{Pattern: `Destination filename \[[^\]]*\]\?\s*$`, Response: "\r"},
			{Pattern: `\[confirm\]\s*$`, Response: "\r"},
			{Pattern: `Over[- ]?write.*\[confirm\]\s*$`, Response: "\r"},
		},
		ErrorPatterns: []string{
			`^% Invalid input detected`,
			`^% Incomplete command`,
			`^% Ambiguous command`,
			`^% Unknown command`,
			`^%Error`,
			`^% ?Error`,
		},
		AbortSequence: "\x03",
		Capture: CaptureSpec{
			PagingDisable: []string{"terminal length 0", "terminal width 0"},
			Command:       "show running-config",
			EndMarker:     `^end$`,
			IncludeEnd:    true,
			NoisePatterns: []string{`^Building configuration\.\.\.$`, `^Current configuration : \d+ bytes$`},
			ValidPattern:  `^(version |hostname |end$)`,
			MinLines:      2,
		},
		Deploy: DeploySpec{
			DefaultStrategy: StrategyMerge,
			Strategies:      []Strategy{StrategyMerge},
			CommentPrefixes: []string{"!"},
			SkipPatterns:    []string{`^end$`, `^Building configuration`, `^Current configuration :`},
			ConfigEnter:     []string{"configure terminal"},
			ConfigExit:      []string{"end"},
			SaveCommands:    []string{"write memory"},
			Checkpoint:      []string{"copy running-config flash:csd-rollback.cfg"},
		},
		Rollback: RollbackSpec{
			Commands:           []string{"configure replace flash:csd-rollback.cfg force"},
			RequiresCheckpoint: true,
			OKPattern:          `(?i)rollback done|configuration replaced|successfully`,
			GenericStrategy:    StrategyMerge,
		},
	}
}

// JunosProcedure is the built-in Juniper Junos recipe.
func JunosProcedure() Procedure {
	return Procedure{
		Vendor:        "juniper",
		Platform:      "junos",
		Prompt:        `^(?:\{[\w:]+\}\s*)?[\w.@-]+[>#] ?$`,
		PagerPattern:  `---\(more( \d+%)?\)---`,
		PagerResponse: " ",
		Confirms: []Confirm{
			{Pattern: `\[yes,no\] \(no\)\s*$`, Response: "yes\r"},
		},
		ErrorPatterns: []string{
			`^error:`,
			`^syntax error`,
			`^unknown command`,
			`^load complete \(\d+ errors\)`,
		},
		AbortSequence: "\x03",
		Capture: CaptureSpec{
			PagingDisable: []string{"set cli screen-length 0", "set cli screen-width 0"},
			Command:       "show configuration | no-more",
			NoisePatterns: []string{`^\{(master|backup|primary|secondary)(:\d+)?\}$`, `^\[edit\]$`},
			ValidPattern:  `^(## Last commit|version |system \{|set )`,
			MinLines:      2,
		},
		Deploy: DeploySpec{
			DefaultStrategy: StrategyCommit,
			Strategies:      []Strategy{StrategyCommit, StrategyReplace},
			CommentPrefixes: []string{"#", "/*"},
			CommitEnter:     []string{"configure private"},
			LoadMerge:       "load merge terminal",
			LoadReplace:     "load override terminal",
			LoadEnd:         "\x04",
			Compare:         "show | compare",
			CommitConfirmed: "commit confirmed %d",
			CommitConfirm:   []string{"commit", "exit"},
			CommitDiscard:   []string{"rollback 0", "exit"},
			CommitOK:        `commit complete`,
			ConfirmMinutes:  5,
		},
		Rollback: RollbackSpec{
			Commands:        []string{"configure private", "rollback 1", "commit", "exit"},
			OKPattern:       `commit complete`,
			GenericStrategy: StrategyReplace,
		},
	}
}

// compiled is a Procedure with its regexes compiled once.
type compiled struct {
	Procedure
	prompt     *regexp.Regexp
	pager      *regexp.Regexp
	errors     []*regexp.Regexp
	confirms   []compiledConfirm
	start, end *regexp.Regexp
	noise      []*regexp.Regexp
	valid      *regexp.Regexp
	skip       []*regexp.Regexp
	commitOK   *regexp.Regexp
	rollbackOK *regexp.Regexp
}

type compiledConfirm struct {
	re   *regexp.Regexp
	resp string
}

func compileProcedure(p Procedure) (*compiled, error) {
	if p.Prompt == "" {
		return nil, contracts.Errf(contracts.ErrInvalid, "procedure has no prompt pattern")
	}
	if p.LineEnding == "" {
		p.LineEnding = "\r"
	}
	if p.Deploy.DefaultStrategy == "" {
		p.Deploy.DefaultStrategy = StrategyPaste
	}
	if len(p.Deploy.Strategies) == 0 {
		p.Deploy.Strategies = []Strategy{p.Deploy.DefaultStrategy}
	}
	c := &compiled{Procedure: p}
	var err error
	mc := func(s string) *regexp.Regexp {
		if s == "" || err != nil {
			return nil
		}
		var re *regexp.Regexp
		re, err = regexp.Compile(s)
		if err != nil {
			err = contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("procedure %s: bad regex %q: %v", p.Vendor, s, err))
		}
		return re
	}
	many := func(ss []string) []*regexp.Regexp {
		out := make([]*regexp.Regexp, 0, len(ss))
		for _, s := range ss {
			if re := mc(s); re != nil {
				out = append(out, re)
			}
		}
		return out
	}
	c.prompt = mc(p.Prompt)
	c.pager = mc(p.PagerPattern)
	c.errors = many(p.ErrorPatterns)
	for _, cf := range p.Confirms {
		if re := mc(cf.Pattern); re != nil {
			c.confirms = append(c.confirms, compiledConfirm{re: re, resp: cf.Response})
		}
	}
	c.start = mc(p.Capture.StartMarker)
	c.end = mc(p.Capture.EndMarker)
	c.noise = many(p.Capture.NoisePatterns)
	c.valid = mc(p.Capture.ValidPattern)
	c.skip = many(p.Deploy.SkipPatterns)
	c.commitOK = mc(p.Deploy.CommitOK)
	c.rollbackOK = mc(p.Rollback.OKPattern)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (c *compiled) supports(s Strategy) bool {
	for _, x := range c.Deploy.Strategies {
		if x == s {
			return true
		}
	}
	return false
}

// errorLine returns the first output line matching an error pattern.
func (c *compiled) errorLine(text string) (string, bool) {
	if len(c.errors) == 0 {
		return "", false
	}
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(ln)
		for _, re := range c.errors {
			if re.MatchString(ln) {
				return ln, true
			}
		}
	}
	return "", false
}

// Timeouts used by the terminal driver; zero values get defaults.
type Timeouts struct {
	Prompt  time.Duration `json:"prompt,omitempty"`  // waiting for a prompt after a short command
	Idle    time.Duration `json:"idle,omitempty"`    // no RX at all while capturing
	Capture time.Duration `json:"capture,omitempty"` // whole capture command
	Settle  time.Duration `json:"settle,omitempty"`  // quiet time after the final prompt
}

func (t Timeouts) withDefaults() Timeouts {
	if t.Prompt <= 0 {
		t.Prompt = 15 * time.Second
	}
	if t.Idle <= 0 {
		t.Idle = 60 * time.Second
	}
	if t.Capture <= 0 {
		t.Capture = 10 * time.Minute
	}
	if t.Settle <= 0 {
		t.Settle = 300 * time.Millisecond
	}
	return t
}
