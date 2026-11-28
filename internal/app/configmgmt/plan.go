package configmgmt

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// waitKind says what to wait for after sending a step.
type waitKind int

const (
	waitPrompt     waitKind = iota // command: wait for prompt, check errors
	waitEcho                       // terminal load: wait for the echo only
	waitEchoPrompt                 // paste line: echo then prompt
)

// step is one line (or raw sequence) sent to the device.
type step struct {
	Text    string
	Raw     bool // send Text without line ending
	Wait    waitKind
	Phase   string // pre | body | post | confirm | discard | rollback
	Applies bool   // success means the device configuration changed
	Commit  bool   // output must match the commit-OK pattern
	Compare bool   // output is the candidate comparison (Junos show | compare)
}

func (s step) display() string {
	if s.Raw {
		return fmt.Sprintf("%q", s.Text)
	}
	return s.Text
}

// plan is the full command sequence for one strategy.
type plan struct {
	Strategy Strategy
	Pre      []step
	BodyWait waitKind
	// BodyApplies: every body line takes effect immediately (line-by-line CLI).
	BodyApplies bool
	Post        []step
	Confirm     []step // after successful verification
	Discard     []step // leave config mode / drop uncommitted candidate
}

// bodyLine filters a candidate line; ok=false means it is not sent.
func (c *compiled) bodyLine(raw string) (string, bool) {
	ln := strings.TrimRight(raw, " \t\r")
	t := strings.TrimSpace(ln)
	if t == "" {
		return "", false
	}
	for _, p := range c.Deploy.CommentPrefixes {
		if strings.HasPrefix(t, p) {
			return "", false
		}
	}
	for _, re := range c.skip {
		if re.MatchString(t) {
			return "", false
		}
	}
	return ln, true
}

func cmds(phase string, ss []string, w waitKind) []step {
	out := make([]step, 0, len(ss))
	for _, s := range ss {
		out = append(out, step{Text: s, Wait: w, Phase: phase})
	}
	return out
}

// buildPlan returns the command plan for a strategy.
func (c *compiled) buildPlan(s Strategy, confirmMinutes int, save bool) (*plan, error) {
	if s == "" {
		s = c.Deploy.DefaultStrategy
	}
	if !s.valid() {
		return nil, contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("unknown strategy %q", s))
	}
	if !c.supports(s) {
		return nil, contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("vendor %s does not support strategy %q (supported: %v)", c.Vendor, s, c.Deploy.Strategies))
	}
	p := &plan{Strategy: s}
	switch s {
	case StrategyPaste:
		p.BodyWait, p.BodyApplies = waitEchoPrompt, true
	case StrategyMerge:
		p.Pre = cmds("pre", c.Deploy.ConfigEnter, waitPrompt)
		p.BodyWait, p.BodyApplies = waitEchoPrompt, true
		p.Post = cmds("post", c.Deploy.ConfigExit, waitPrompt)
		p.Discard = cmds("discard", c.Deploy.ConfigExit, waitPrompt)
	case StrategyCommit, StrategyReplace:
		load := c.Deploy.LoadMerge
		if s == StrategyReplace {
			load = c.Deploy.LoadReplace
		}
		if load == "" || c.Deploy.LoadEnd == "" || c.Deploy.CommitConfirmed == "" {
			return nil, contracts.Errf(contracts.ErrInvalid, "procedure lacks commit/load commands")
		}
		if confirmMinutes <= 0 {
			confirmMinutes = c.Deploy.ConfirmMinutes
		}
		if confirmMinutes <= 0 {
			confirmMinutes = 5
		}
		p.Pre = append(cmds("pre", c.Deploy.CommitEnter, waitPrompt), step{Text: load, Wait: waitEcho, Phase: "pre"})
		p.BodyWait = waitEcho
		p.Post = []step{{Text: c.Deploy.LoadEnd, Raw: true, Wait: waitPrompt, Phase: "post"}}
		if c.Deploy.Compare != "" {
			p.Post = append(p.Post, step{Text: c.Deploy.Compare, Wait: waitPrompt, Phase: "post", Compare: true})
		}
		cc := c.Deploy.CommitConfirmed
		if strings.Contains(cc, "%d") {
			cc = fmt.Sprintf(cc, confirmMinutes)
		}
		p.Post = append(p.Post, step{Text: cc, Wait: waitPrompt, Phase: "post", Applies: true, Commit: c.commitOK != nil})
		for _, x := range c.Deploy.CommitConfirm {
			p.Confirm = append(p.Confirm, step{Text: x, Wait: waitPrompt, Phase: "confirm", Commit: x == "commit" && c.commitOK != nil})
		}
		p.Discard = cmds("discard", c.Deploy.CommitDiscard, waitPrompt)
	}
	if save {
		p.Confirm = append(p.Confirm, cmds("confirm", c.Deploy.SaveCommands, waitPrompt)...)
	}
	return p, nil
}

// forEachBody streams the candidate body lines through fn.
func (c *compiled) forEachBody(ctx context.Context, r io.Reader, fn func(line string) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		raw, err := readLine(br)
		if len(raw) > 0 {
			if ln, ok := c.bodyLine(raw); ok {
				if cerr := ctx.Err(); cerr != nil {
					return cerr
				}
				if ferr := fn(ln); ferr != nil {
					return ferr
				}
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
