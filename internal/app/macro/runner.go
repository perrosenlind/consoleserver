package macro

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/expr"
	"github.com/perrosenlind/consoleserver/internal/app/workflow/clock"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Runner executes macros against broker sessions. The zero value is not
// usable; Broker is required. Runner is safe for concurrent use.
type Runner struct {
	Broker    contracts.Broker
	Clock     clock.Clock    // default real clock
	Approvals ApprovalWaiter // optional; without it approval_required fails the step
	Logger    *slog.Logger   // default slog.Default()
	// MatchBuffer bounds the sliding window of stripped output that patterns
	// are matched against (default 64 KiB). Older output is discarded.
	MatchBuffer int
	// TranscriptMax bounds transcript text bytes (default 256 KiB).
	TranscriptMax int
}

// Options parameterize one run.
type Options struct {
	Source          contracts.Source // default MACRO; workflows pass WORKFLOW
	PrincipalName   string           // default "anonymous"
	ClientID        string           // default "macro-<random>"
	Vars            map[string]string
	Inputs          map[string]any // visible to templates as inputs.*
	Vendor          string         // vendor of the target device ("" = unknown)
	Redact          []string       // plaintexts (e.g. resolved secrets) masked in the transcript
	ApprovalTimeout time.Duration  // max wait for a TX approval; default 10m
}

// Status of a run.
type Status string

const (
	StatusSucceeded Status = "succeeded"
	StatusFailed    Status = "failed"
	StatusCancelled Status = "cancelled"
)

// EntryKind classifies transcript entries.
type EntryKind string

const (
	EntryTX    EntryKind = "tx"
	EntryRX    EntryKind = "rx" // ANSI-stripped output
	EntryMatch EntryKind = "match"
	EntryEvent EntryKind = "event"
	EntryInfo  EntryKind = "info"
)

// Entry is one transcript record.
type Entry struct {
	TS   time.Time `json:"ts"`
	Kind EntryKind `json:"kind"`
	Step int       `json:"step"`
	Text string    `json:"text"`
}

// Result of a macro run.
type Result struct {
	MacroID    string            `json:"macro_id,omitempty"`
	SessionID  string            `json:"session_id"`
	Status     Status            `json:"status"`
	Error      string            `json:"error,omitempty"`
	FailedStep int               `json:"failed_step"` // -1 when none
	Vars       map[string]string `json:"vars"`
	Transcript []Entry           `json:"transcript"`
	Truncated  bool              `json:"transcript_truncated,omitempty"`
	StartedAt  time.Time         `json:"started_at"`
	FinishedAt time.Time         `json:"finished_at"`
}

// Output returns the concatenated RX text of the transcript.
func (r *Result) Output() string {
	var b strings.Builder
	for _, e := range r.Transcript {
		if e.Kind == EntryRX {
			b.WriteString(e.Text)
		}
	}
	return b.String()
}

func randomID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type run struct {
	r      *Runner
	clk    clock.Clock
	m      *Macro
	opts   Options
	sid    string
	p      contracts.Principal
	sub    contracts.Subscription
	strip  ansiStripper
	buf    []byte
	bufMax int
	vars   map[string]string
	last   []string // last match groups
	lastRe *regexp.Regexp
	res    *Result
	tbytes int
	tmax   int
	step   int
}

// Run executes m on session sessionID. It always returns a non-nil Result;
// err is non-nil when the macro did not succeed. Broker errors (e.g. a
// *contracts.Error with code risk_blocked) are wrapped and can be inspected
// with errors.As.
func (r *Runner) Run(ctx context.Context, sessionID string, m *Macro, opts Options) (*Result, error) {
	clk := clock.Or(r.Clock)
	res := &Result{MacroID: m.ID, SessionID: sessionID, FailedStep: -1, StartedAt: clk.Now(), Vars: map[string]string{}}
	finish := func(err error) (*Result, error) {
		res.FinishedAt = clk.Now()
		switch {
		case err == nil:
			res.Status = StatusSucceeded
		case errors.Is(err, context.Canceled):
			res.Status = StatusCancelled
		default:
			res.Status = StatusFailed
		}
		if err != nil {
			res.Error = redact(err.Error(), opts.Redact)
		}
		return res, err
	}
	if err := ctx.Err(); err != nil {
		return finish(err)
	}
	if err := m.Validate(); err != nil {
		return finish(err)
	}
	if m.Vendor != "" && opts.Vendor != "" && !strings.EqualFold(m.Vendor, opts.Vendor) {
		return finish(fmt.Errorf("%w: macro is for %q, device is %q", ErrVendorMismatch, m.Vendor, opts.Vendor))
	}
	if opts.Source == "" {
		opts.Source = contracts.SourceMacro
	}
	if opts.PrincipalName == "" {
		opts.PrincipalName = "anonymous"
	}
	if opts.ClientID == "" {
		opts.ClientID = "macro-" + randomID()
	}
	if opts.ApprovalTimeout <= 0 {
		opts.ApprovalTimeout = 10 * time.Minute
	}
	rn := &run{
		r: r, clk: clk, m: m, opts: opts, sid: sessionID, res: res,
		p:      contracts.Principal{Name: opts.PrincipalName, Source: opts.Source, ClientID: opts.ClientID},
		bufMax: r.MatchBuffer, tmax: r.TranscriptMax, vars: map[string]string{},
	}
	if rn.bufMax <= 0 {
		rn.bufMax = DefaultMatchBuffer
	}
	if rn.tmax <= 0 {
		rn.tmax = DefaultTranscriptMax
	}
	for k, v := range m.Vars {
		rn.vars[k] = v
	}
	for k, v := range opts.Vars {
		rn.vars[k] = v
	}
	maxDur := time.Duration(m.MaxDuration)
	if maxDur <= 0 {
		maxDur = DefaultMaxDuration
	}
	rctx, cancel := clock.WithTimeout(ctx, clk, maxDur)
	defer cancel()
	sub, err := r.Broker.Attach(rctx, sessionID, rn.p, 0, false)
	if err != nil {
		return finish(fmt.Errorf("attach: %w", err))
	}
	rn.sub = sub
	defer sub.Close()
	err = rn.exec(rctx)
	if err != nil && errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
		err = fmt.Errorf("%w: macro exceeded max duration %s", ErrTimeout, maxDur)
	}
	if err != nil {
		res.FailedStep = rn.step
	}
	for k, v := range rn.vars {
		res.Vars[k] = v
	}
	return finish(err)
}

func (rn *run) env() expr.Env {
	vars := make(map[string]any, len(rn.vars))
	for k, v := range rn.vars {
		vars[k] = v
	}
	inputs := rn.opts.Inputs
	if inputs == nil {
		inputs = map[string]any{}
	}
	return expr.Env{"vars": vars, "inputs": inputs}
}

func (rn *run) render(s string) (string, error) {
	if !strings.Contains(s, "${") {
		return s, nil
	}
	return expr.RenderString(s, rn.env())
}

func (rn *run) labelIndex(l string) int {
	for i, s := range rn.m.Steps {
		if s.Label == l {
			return i
		}
	}
	return -1 // unreachable after Validate
}

func (rn *run) exec(ctx context.Context) error {
	pc, transitions := 0, 0
	for pc < len(rn.m.Steps) {
		transitions++
		if transitions > DefaultMaxTransition {
			return ErrTooManySteps
		}
		rn.step = pc
		s := rn.m.Steps[pc]
		next := pc + 1
		var err error
		switch s.Op {
		case OpSend:
			err = rn.doSend(ctx, s.Text, s.Newline == nil || *s.Newline, s.Secret)
		case OpSleep:
			err = rn.loop(ctx, time.Duration(s.Duration), nil, nil)
			if errors.Is(err, errTimer) {
				err = nil
			}
		case OpWaitFor:
			next, err = rn.doExpect(ctx, s, []Case{{Pattern: s.Pattern, Regex: s.Regex, Var: s.Var, Group: s.Group}}, next)
		case OpExpectAny:
			next, err = rn.doExpect(ctx, s, s.Cases, next)
		case OpSetVar:
			err = rn.doSetVar(s)
		case OpFail:
			msg, rerr := rn.render(s.Message)
			if rerr != nil {
				msg = s.Message
			}
			err = fmt.Errorf("%w: %s", ErrFailed, msg)
		case OpGoto:
			next = rn.labelIndex(s.Goto)
		}
		if err != nil {
			return err
		}
		pc = next
	}
	return nil
}

func (rn *run) doSend(ctx context.Context, text string, newline, secret bool) error {
	t, err := rn.render(text)
	if err != nil {
		return err
	}
	if newline {
		nl := rn.m.Newline
		if nl == "" {
			nl = "\r"
		}
		t += nl
	}
	shown := t
	if secret {
		shown = "***"
	}
	rn.record(EntryTX, shown)
	err = rn.r.Broker.Send(ctx, rn.sid, contracts.TXRequest{Data: []byte(t), Principal: rn.p})
	if err == nil {
		return nil
	}
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrApprovalRequired {
		return fmt.Errorf("send: %w", err)
	}
	id, _ := ce.Details["approval_id"].(string)
	if id == "" || rn.r.Approvals == nil {
		return fmt.Errorf("send: approval required but cannot wait for it: %w", err)
	}
	rn.record(EntryInfo, "waiting for approval "+id)
	actx, cancel := clock.WithTimeout(ctx, rn.clk, rn.opts.ApprovalTimeout)
	defer cancel()
	type outcome struct {
		st  contracts.ApprovalState
		err error
	}
	done := make(chan struct{})
	var out outcome
	go func() {
		defer close(done)
		out.st, out.err = rn.r.Approvals.WaitApproval(actx, id)
	}()
	// Keep draining output while waiting so the reply to the queued TX
	// (sent by the broker once approved) is not lost.
	if lerr := rn.loop(actx, 0, done, nil); lerr != nil && !errors.Is(lerr, errDone) {
		cancel()
		<-done
		if errors.Is(lerr, ErrSessionClosed) {
			return lerr
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: approval %s not decided in time", ErrApprovalDenied, id)
	}
	if out.err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if actx.Err() != nil {
			return fmt.Errorf("%w: approval %s not decided in time", ErrApprovalDenied, id)
		}
		return fmt.Errorf("%w: approval %s: %v", ErrApprovalDenied, id, out.err)
	}
	if out.st != contracts.ApprovalApproved {
		return fmt.Errorf("%w: approval %s %s", ErrApprovalDenied, id, out.st)
	}
	rn.record(EntryInfo, "approval "+id+" approved")
	return nil
}

type compiled struct {
	re *regexp.Regexp
	c  Case
}

func (rn *run) doExpect(ctx context.Context, s Step, cases []Case, next int) (int, error) {
	timeout := time.Duration(s.Timeout)
	if timeout <= 0 {
		timeout = time.Duration(rn.m.DefaultTimeout)
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	cs := make([]compiled, len(cases))
	for i, c := range cases {
		p, err := rn.render(c.Pattern)
		if err != nil {
			return 0, err
		}
		if !c.Regex {
			p = regexp.QuoteMeta(p)
		}
		re, err := regexp.Compile(p)
		if err != nil {
			return 0, fmt.Errorf("pattern: %w", err)
		}
		cs[i] = compiled{re: re, c: c}
	}
	for sends := 0; ; sends++ {
		if sends > DefaultMaxTransition {
			return 0, ErrTooManySteps
		}
		hit := -1
		var groups []string
		check := func() bool {
			hit, groups = rn.match(cs)
			return hit >= 0
		}
		err := rn.loop(ctx, timeout, nil, check)
		if errors.Is(err, errTimer) {
			rn.record(EntryInfo, "timeout after "+timeout.String())
			switch {
			case s.OnTimeout == "continue":
				return next, nil
			case strings.HasPrefix(s.OnTimeout, "goto:"):
				return rn.labelIndex(strings.TrimPrefix(s.OnTimeout, "goto:")), nil
			}
			return 0, fmt.Errorf("%w (%s)", ErrTimeout, timeout)
		}
		if err != nil {
			return 0, err
		}
		c := cs[hit].c
		rn.last, rn.lastRe = groups, cs[hit].re
		rn.record(EntryMatch, groups[0])
		if c.Var != "" {
			g, gerr := groupIndex(cs[hit].re, c.Group)
			if gerr != nil {
				return 0, gerr
			}
			rn.setVar(c.Var, groups[g])
		}
		switch c.Action {
		case ActionGoto:
			return rn.labelIndex(c.Goto), nil
		case ActionFail:
			msg, rerr := rn.render(c.Message)
			if rerr != nil || msg == "" {
				msg = "matched " + c.Pattern
			}
			return 0, fmt.Errorf("%w: %s", ErrFailed, msg)
		case ActionSend:
			if err := rn.doSend(ctx, c.Send, false, false); err != nil {
				return 0, err
			}
			continue
		}
		return next, nil
	}
}

// match finds the case whose match starts earliest in the buffer (ties go to
// the earlier case) and consumes the buffer through the end of the match.
func (rn *run) match(cs []compiled) (int, []string) {
	best, bestStart := -1, 0
	var bestLoc []int
	for i, c := range cs {
		loc := c.re.FindSubmatchIndex(rn.buf)
		if loc == nil {
			continue
		}
		if best < 0 || loc[0] < bestStart {
			best, bestStart, bestLoc = i, loc[0], loc
		}
	}
	if best < 0 {
		return -1, nil
	}
	groups := make([]string, len(bestLoc)/2)
	for g := range groups {
		if bestLoc[2*g] >= 0 {
			groups[g] = string(rn.buf[bestLoc[2*g]:bestLoc[2*g+1]])
		}
	}
	rn.buf = append(rn.buf[:0], rn.buf[bestLoc[1]:]...)
	return best, groups
}

func (rn *run) setVar(name, v string) {
	if len(v) > maxVarLen {
		v = v[:maxVarLen]
	}
	rn.vars[name] = v
}

func (rn *run) doSetVar(s Step) error {
	if s.Value != "" {
		v, err := rn.render(s.Value)
		if err != nil {
			return err
		}
		rn.setVar(s.Var, v)
		return nil
	}
	if rn.last == nil {
		return fmt.Errorf("set_var %s: no previous match to capture from", s.Var)
	}
	g, err := groupIndex(rn.lastRe, s.Group)
	if err != nil {
		return err
	}
	rn.setVar(s.Var, rn.last[g])
	return nil
}

var (
	errTimer = errors.New("timer")
	errDone  = errors.New("done")
)

// loop pumps frames until check() is true (returns nil), done is closed
// (errDone), the timer fires (errTimer; timeout 0 = no timer), the session
// ends, or ctx is done.
func (rn *run) loop(ctx context.Context, timeout time.Duration, done <-chan struct{}, check func() bool) error {
	if check != nil && check() {
		return nil
	}
	var tc <-chan time.Time
	if timeout > 0 {
		t := rn.clk.NewTimer(timeout)
		defer t.Stop()
		tc = t.C()
	}
	frames := rn.sub.Frames()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-done:
			return errDone
		case <-tc:
			return errTimer
		case f, ok := <-frames:
			if !ok {
				return ErrSessionClosed
			}
			if err := rn.handle(f); err != nil {
				return err
			}
			if check != nil && check() {
				return nil
			}
		}
	}
}

func (rn *run) handle(f contracts.Frame) error {
	switch f.Dir {
	case contracts.DirRX:
		start := len(rn.buf)
		rn.buf = rn.strip.Strip(rn.buf, f.Data)
		rn.record(EntryRX, string(rn.buf[start:]))
		if over := len(rn.buf) - rn.bufMax; over > 0 {
			rn.buf = append(rn.buf[:0], rn.buf[over:]...)
		}
	case contracts.DirEvent:
		if f.Event == nil {
			return nil
		}
		switch f.Event.Type {
		case contracts.EvGap:
			rn.record(EntryEvent, fmt.Sprintf("gap: %d frames lost", f.Event.Count))
		case contracts.EvClosed:
			rn.record(EntryEvent, "session closed")
			return ErrSessionClosed
		case contracts.EvDeviceGone, contracts.EvDeviceBack:
			rn.record(EntryEvent, string(f.Event.Type))
		}
	}
	return nil
}

func redact(s string, secrets []string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "***")
		}
	}
	return s
}

func (rn *run) record(k EntryKind, text string) {
	if text == "" {
		return
	}
	text = redact(text, rn.opts.Redact)
	if rn.tbytes+len(text) > rn.tmax {
		rn.res.Truncated = true
		return
	}
	rn.tbytes += len(text)
	tr := rn.res.Transcript
	if k == EntryRX && len(tr) > 0 && tr[len(tr)-1].Kind == EntryRX && tr[len(tr)-1].Step == rn.step {
		tr[len(tr)-1].Text += text
		return
	}
	rn.res.Transcript = append(tr, Entry{TS: rn.clk.Now(), Kind: k, Step: rn.step, Text: text})
}

// Target is one device/session a macro runs against.
type Target struct {
	DeviceID  string `json:"device_id,omitempty"`
	SessionID string `json:"session_id"`
	Vendor    string `json:"vendor,omitempty"`
}

// TargetResult is the outcome for one target of RunGroup.
type TargetResult struct {
	Target Target  `json:"target"`
	Result *Result `json:"result"`
	Err    error   `json:"-"`
}

// RunGroup runs m against every target with at most parallelism concurrent
// runs (default 4). Results are returned in target order.
func (r *Runner) RunGroup(ctx context.Context, targets []Target, m *Macro, opts Options, parallelism int) []TargetResult {
	if parallelism <= 0 {
		parallelism = 4
	}
	out := make([]TargetResult, len(targets))
	sem := make(chan struct{}, parallelism)
	var wg sync.WaitGroup
	for i, t := range targets {
		out[i].Target = t
		var acquired bool
		if ctx.Err() == nil {
			select {
			case sem <- struct{}{}:
				acquired = true
			case <-ctx.Done():
			}
		}
		if !acquired {
			out[i].Err = ctx.Err()
			out[i].Result = &Result{SessionID: t.SessionID, Status: StatusCancelled, FailedStep: -1, Error: ctx.Err().Error()}
			continue
		}
		wg.Add(1)
		go func(i int, t Target) {
			defer wg.Done()
			defer func() { <-sem }()
			o := opts
			o.Vendor = t.Vendor
			o.ClientID = ""
			out[i].Result, out[i].Err = r.Run(ctx, t.SessionID, m, o)
		}(i, t)
	}
	wg.Wait()
	return out
}
