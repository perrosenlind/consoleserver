package risk

import (
	"fmt"
	"path"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Verdict is the outcome of a policy check, ordered by severity.
type Verdict uint8

// The numeric values are stable (they appear in JSON); the severity order is
// Rank: Allow < NeedsApproval < NeedsConfirm < Block.
const (
	Allow Verdict = iota
	NeedsApproval
	Block
	// NeedsConfirm: interactive sources confirm in-pane (an approval the
	// typing user may decide); automation sources need an approval.
	NeedsConfirm
)

// Rank is the severity of a verdict (higher is stricter).
func (v Verdict) Rank() int {
	switch v {
	case NeedsApproval:
		return 1
	case NeedsConfirm:
		return 2
	case Block:
		return 3
	}
	return 0
}

// Held reports whether the verdict holds the request for a decision
// (approval or confirm).
func (v Verdict) Held() bool { return v == NeedsApproval || v == NeedsConfirm }

func (v Verdict) String() string {
	switch v {
	case Allow:
		return "allow"
	case NeedsApproval:
		return "approval"
	case NeedsConfirm:
		return "confirm"
	case Block:
		return "block"
	}
	return fmt.Sprintf("verdict(%d)", uint8(v))
}

// Action returns the contract action of a verdict.
func (v Verdict) Action() contracts.RiskAction {
	switch v {
	case NeedsApproval:
		return contracts.RiskApproval
	case NeedsConfirm:
		return contracts.RiskConfirm
	case Block:
		return contracts.RiskBlock
	}
	return contracts.RiskAllow
}

func verdictOf(a contracts.RiskAction) (Verdict, bool) {
	switch a {
	case contracts.RiskAllow:
		return Allow, true
	case contracts.RiskApproval:
		return NeedsApproval, true
	case contracts.RiskBlock:
		return Block, true
	case contracts.RiskConfirm:
		return NeedsConfirm, true
	}
	return 0, false
}

// Target is the scope context of a check. An empty Vendor means the vendor
// is unknown: vendor-scoped rules of every vendor then apply when they demand
// approval, confirm or block (never allow); see the package doc.
type Target struct {
	Vendor  string `json:"vendor,omitempty"`
	Device  string `json:"device,omitempty"`
	Profile string `json:"profile,omitempty"`
	// DeviceName is informational (confirmation prompts, the critical-rule
	// confirm phrase); it is not part of any scope match.
	DeviceName string `json:"device_name,omitempty"`
}

// Scope levels, least to most specific.
const (
	levelGlobal = iota
	levelVendor
	levelProfile
	levelDevice
)

type scope struct {
	level int
	id    string
}

// ParseScope validates a scope string: "global" | "" | "vendor:<id>" |
// "profile:<id>" | "device:<id>".
func ParseScope(s string) error {
	_, err := parseScope(s)
	return err
}

func parseScope(s string) (scope, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "global") {
		return scope{level: levelGlobal}, nil
	}
	k, id, ok := strings.Cut(s, ":")
	if !ok || id == "" {
		return scope{}, fmt.Errorf("risk: invalid scope %q", s)
	}
	switch strings.ToLower(k) {
	case "vendor":
		return scope{level: levelVendor, id: strings.ToLower(id)}, nil
	case "profile":
		return scope{level: levelProfile, id: id}, nil
	case "device":
		return scope{level: levelDevice, id: id}, nil
	}
	return scope{}, fmt.Errorf("risk: invalid scope kind %q", k)
}

func (sc scope) applies(t Target) bool {
	switch sc.level {
	case levelGlobal:
		return true
	case levelVendor:
		return t.Vendor != "" && strings.EqualFold(t.Vendor, sc.id)
	case levelProfile:
		return t.Profile != "" && t.Profile == sc.id
	case levelDevice:
		return t.Device != "" && t.Device == sc.id
	}
	return false
}

// appliesRule is applies plus the unknown-vendor union: a vendor-scoped rule
// whose verdict is stricter than allow applies to a target whose vendor is
// unknown, so destructive-command protection never depends on the vendor
// having been identified. Allow rules (including window-gated allows) of a
// vendor never apply to an unknown vendor.
func (sc scope) appliesRule(t Target, v Verdict) bool {
	if sc.level == levelVendor && t.Vendor == "" {
		return v != Allow
	}
	return sc.applies(t)
}

func (sc scope) String() string {
	switch sc.level {
	case levelVendor:
		return "vendor:" + sc.id
	case levelProfile:
		return "profile:" + sc.id
	case levelDevice:
		return "device:" + sc.id
	}
	return "global"
}

// MatchKind selects what a rule's pattern is matched against.
type MatchKind uint8

const (
	MatchLine   MatchKind = iota // an assembled TX line
	MatchAction                  // an action name, e.g. "config.apply"
)

// ActionPrefix marks a contracts.RiskRule pattern as an action rule.
const ActionPrefix = "action:"

// Rule is a risk rule plus the match kind (not yet in the contract).
type Rule struct {
	contracts.RiskRule
	Kind MatchKind `json:"kind"`
}

// RuleFromContract converts a contract rule; a Pattern starting with
// "action:" becomes an action rule on the remainder.
func RuleFromContract(r contracts.RiskRule) Rule {
	if rest, ok := strings.CutPrefix(r.Pattern, ActionPrefix); ok {
		r.Pattern = rest
		return Rule{RiskRule: r, Kind: MatchAction}
	}
	return Rule{RiskRule: r, Kind: MatchLine}
}

// RulesFromContract converts a slice of contract rules.
func RulesFromContract(rs []contracts.RiskRule) []Rule {
	out := make([]Rule, len(rs))
	for i, r := range rs {
		out[i] = RuleFromContract(r)
	}
	return out
}

// PreAuthorization pre-approves matching requests (§44 "policies may
// pre-authorize particular automations").
type PreAuthorization struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
	// RuleIDs the pre-authorization covers (empty = any rule, but then
	// Actions must be set).
	RuleIDs []string `json:"rule_ids,omitempty"`
	// Actions are path.Match globs on action names ("network.nat.*"). Only
	// consulted for MatchAction checks. Empty = any action.
	Actions []string `json:"actions,omitempty"`
	// Sources the pre-authorization applies to (empty = all).
	Sources []contracts.Source `json:"sources,omitempty"`
	// Principals are path.Match globs on Principal.ClientID or Name
	// ("workflow:nightly-*"). Empty = any.
	Principals []string `json:"principals,omitempty"`
	// Scope restricts targets ("" = global = any target).
	Scope string `json:"scope,omitempty"`
	// Window, if set, must be open.
	Window string `json:"window,omitempty"`
	// NotAfter, if non-zero, ends the pre-authorization.
	NotAfter time.Time `json:"not_after,omitzero"`
	// OverrideBlock also turns block decisions into allow.
	OverrideBlock bool `json:"override_block,omitempty"`
}

// Policy is the complete risk configuration.
type Policy struct {
	Rules   []Rule             `json:"rules"`
	Windows []Window           `json:"windows,omitempty"`
	PreAuth []PreAuthorization `json:"pre_authorizations,omitempty"`
	// Default is the verdict when no rule matches (zero value Allow).
	Default Verdict `json:"default"`
}

type compiledRule struct {
	Rule
	re      *regexp.Regexp
	verdict Verdict
	scope   scope
	window  *compiledWindow // nil = always
	sources map[contracts.Source]bool
}

type compiledPreAuth struct {
	PreAuthorization
	rules   map[string]bool
	sources map[contracts.Source]bool
	scope   scope
	window  *compiledWindow
}

type compiledPolicy struct {
	rules   []compiledRule
	preauth []compiledPreAuth
	windows map[string]*compiledWindow
	def     Verdict
}

func sourceSet(ss []contracts.Source) map[contracts.Source]bool {
	if len(ss) == 0 {
		return nil
	}
	m := make(map[contracts.Source]bool, len(ss))
	for _, s := range ss {
		m[s] = true
	}
	return m
}

func compilePolicy(p Policy) (*compiledPolicy, error) {
	cp := &compiledPolicy{windows: map[string]*compiledWindow{}, def: p.Default}
	if p.Default > NeedsConfirm {
		return nil, fmt.Errorf("risk: invalid default verdict %d", p.Default)
	}
	for _, w := range p.Windows {
		cw, err := compileWindow(w)
		if err != nil {
			return nil, err
		}
		if _, dup := cp.windows[w.ID]; dup {
			return nil, fmt.Errorf("risk: duplicate window %q", w.ID)
		}
		cp.windows[w.ID] = cw
	}
	window := func(id, owner string) (*compiledWindow, error) {
		if id == "" {
			return nil, nil
		}
		w, ok := cp.windows[id]
		if !ok {
			return nil, fmt.Errorf("risk: %s: unknown maintenance window %q", owner, id)
		}
		return w, nil
	}
	for _, r := range p.Rules {
		if !r.Enabled {
			continue
		}
		v, ok := verdictOf(r.Action)
		if !ok {
			return nil, fmt.Errorf("risk: rule %q: invalid action %q", r.ID, r.Action)
		}
		if r.Pattern == "" {
			return nil, fmt.Errorf("risk: rule %q: empty pattern", r.ID)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("risk: rule %q: %w", r.ID, err)
		}
		sc, err := parseScope(r.Scope)
		if err != nil {
			return nil, fmt.Errorf("risk: rule %q: %w", r.ID, err)
		}
		w, err := window(r.MaintenanceWindow, "rule "+r.ID)
		if err != nil {
			return nil, err
		}
		cp.rules = append(cp.rules, compiledRule{Rule: r, re: re, verdict: v, scope: sc, window: w, sources: sourceSet(r.Sources)})
	}
	for _, pa := range p.PreAuth {
		if !pa.Enabled {
			continue
		}
		if len(pa.RuleIDs) == 0 && len(pa.Actions) == 0 {
			return nil, fmt.Errorf("risk: pre-authorization %q: needs rule_ids or actions", pa.ID)
		}
		for _, g := range append(append([]string(nil), pa.Actions...), pa.Principals...) {
			if _, err := path.Match(g, ""); err != nil {
				return nil, fmt.Errorf("risk: pre-authorization %q: bad glob %q", pa.ID, g)
			}
		}
		sc, err := parseScope(pa.Scope)
		if err != nil {
			return nil, fmt.Errorf("risk: pre-authorization %q: %w", pa.ID, err)
		}
		w, err := window(pa.Window, "pre-authorization "+pa.ID)
		if err != nil {
			return nil, err
		}
		c := compiledPreAuth{PreAuthorization: pa, sources: sourceSet(pa.Sources), scope: sc, window: w}
		if len(pa.RuleIDs) > 0 {
			c.rules = map[string]bool{}
			for _, id := range pa.RuleIDs {
				c.rules[id] = true
			}
		}
		cp.preauth = append(cp.preauth, c)
	}
	return cp, nil
}

// Input is one policy evaluation request.
type Input struct {
	Kind      MatchKind
	Text      string // TX line or action name
	Principal contracts.Principal
	Target    Target
	At        time.Time // zero = engine clock
}

// Decision is the result of a check. It mirrors the broker hook's Decision
// {Allow|Block|NeedsApproval, RuleID, Reason} plus audit details.
type Decision struct {
	Verdict    Verdict `json:"verdict"`
	RuleID     string  `json:"rule_id,omitempty"`
	RuleName   string  `json:"rule_name,omitempty"`
	Reason     string  `json:"reason,omitempty"`
	Scope      string  `json:"scope,omitempty"`
	ApprovalID string  `json:"approval_id,omitempty"`
	PreAuthID  string  `json:"pre_auth_id,omitempty"` // pre-authorization or window-gated rule that allowed it
	Window     string  `json:"window,omitempty"`
	// Consequence and Critical come from the deciding rule.
	Consequence string `json:"consequence,omitempty"`
	Critical    bool   `json:"critical,omitempty"`
	// VendorUnknown: the target vendor was unknown and the deciding rule is
	// a vendor rule applied through the unknown-vendor union.
	VendorUnknown bool `json:"vendor_unknown,omitempty"`
	// Mode is set by TXFilter for held requests: ModeConfirm when the typing
	// interactive user may confirm in-pane, otherwise ModeApproval.
	Mode string `json:"mode,omitempty"`
	// ConfirmPhrase must be typed to confirm a critical rule.
	ConfirmPhrase string `json:"confirm_phrase,omitempty"`
	// ConfirmMode is the critical-confirmation mode applied (ConfirmClick ...).
	ConfirmMode string `json:"confirm_mode,omitempty"`
	// Command is the redacted deciding line (TXFilter only).
	Command string `json:"command,omitempty"`
	// Vendor, DeviceID and DeviceName describe the target (TXFilter only).
	Vendor     string `json:"vendor,omitempty"`
	DeviceID   string `json:"device_id,omitempty"`
	DeviceName string `json:"device_name,omitempty"`
	// LineErase and LineLength tell an interactive client how to erase the
	// refused line from the device's input line (TXFilter only): the
	// target's erase mode (EraseDel ...) and the longest text the device
	// line may hold, in characters.
	LineErase  string `json:"line_erase,omitempty"`
	LineLength int    `json:"line_length,omitempty"`
	// Audited: TXFilter emitted a risk event for this decision.
	Audited bool `json:"-"`
}

// Approval modes (Decision.Mode, Approval.Context["mode"]).
const (
	ModeApproval = "approval"
	ModeConfirm  = "confirm"
)

func (d Decision) details() map[string]any {
	m := map[string]any{"rule_id": d.RuleID}
	add := func(k, v string) {
		if v != "" {
			m[k] = v
		}
	}
	add("rule_name", d.RuleName)
	add("scope", d.Scope)
	add("consequence", d.Consequence)
	add("command", d.Command)
	add("vendor", d.Vendor)
	add("device_id", d.DeviceID)
	add("device_name", d.DeviceName)
	if d.Critical {
		m["critical"] = true
	}
	if d.VendorUnknown {
		m["vendor_unknown"] = true
	}
	add("line_erase", d.LineErase)
	if d.LineLength > 0 {
		m["line_length"] = d.LineLength
	}
	return m
}

// Err returns the client-facing error for a decision: nil for Allow,
// risk_blocked for Block and approval_required (details.approval_id, mode,
// confirm_phrase) for NeedsApproval and NeedsConfirm. Details also carry
// rule_id, rule_name, scope, consequence, critical and the redacted command
// when known, so an interactive client can show what happened.
func (d Decision) Err() error {
	switch d.Verdict {
	case Block:
		e := contracts.Errf(contracts.ErrRiskBlocked, d.Reason)
		e.Details = d.details()
		if d.ApprovalID != "" {
			e.Details["pending_approval_id"] = d.ApprovalID
		}
		return e
	case NeedsApproval, NeedsConfirm:
		e := contracts.Errf(contracts.ErrApprovalRequired, d.Reason)
		e.Details = d.details()
		e.Details["approval_id"] = d.ApprovalID
		mode := d.Mode
		if mode == "" {
			mode = ModeApproval
		}
		e.Details["mode"] = mode
		if d.ConfirmPhrase != "" {
			e.Details["confirm_phrase"] = d.ConfirmPhrase
		}
		if d.ConfirmMode != "" {
			e.Details["confirm_mode"] = d.ConfirmMode
		}
		return e
	}
	return nil
}

// Engine evaluates inputs against a Policy. SetPolicy swaps atomically; safe
// for concurrent use.
type Engine struct {
	p     atomic.Pointer[compiledPolicy]
	clock func() time.Time
}

// NewEngine compiles p. clock nil = time.Now.
func NewEngine(p Policy, clock func() time.Time) (*Engine, error) {
	if clock == nil {
		clock = time.Now
	}
	e := &Engine{clock: clock}
	if err := e.SetPolicy(p); err != nil {
		return nil, err
	}
	return e, nil
}

// SetPolicy validates and installs p; on error the old policy stays.
func (e *Engine) SetPolicy(p Policy) error {
	cp, err := compilePolicy(p)
	if err != nil {
		return err
	}
	e.p.Store(cp)
	return nil
}

// Now returns the engine clock time.
func (e *Engine) Now() time.Time { return e.clock() }

// WindowOpen reports whether the named window is open now.
func (e *Engine) WindowOpen(id string) bool {
	w, ok := e.p.Load().windows[id]
	return ok && w.active(e.clock())
}

func (r *compiledRule) applies(in *Input, at time.Time) bool {
	if r.Kind != in.Kind || !r.scope.appliesRule(in.Target, r.verdict) {
		return false
	}
	if r.sources != nil && !r.sources[in.Principal.Source] {
		return false
	}
	if r.window != nil && !r.window.active(at) {
		return false
	}
	return r.re.MatchString(in.Text)
}

func globAny(globs []string, vals ...string) bool {
	for _, g := range globs {
		for _, v := range vals {
			if v == "" {
				continue
			}
			if ok, _ := path.Match(g, v); ok {
				return true
			}
		}
	}
	return false
}

func (pa *compiledPreAuth) covers(in *Input, at time.Time, d Decision) bool {
	if d.Verdict == Block && !pa.OverrideBlock {
		return false
	}
	if !pa.NotAfter.IsZero() && !at.Before(pa.NotAfter) {
		return false
	}
	if pa.rules != nil && !pa.rules[d.RuleID] {
		return false
	}
	if len(pa.Actions) > 0 && (in.Kind != MatchAction || !globAny(pa.Actions, in.Text)) {
		return false
	}
	if pa.sources != nil && !pa.sources[in.Principal.Source] {
		return false
	}
	if len(pa.Principals) > 0 && !globAny(pa.Principals, in.Principal.ClientID, in.Principal.Name) {
		return false
	}
	if !pa.scope.applies(in.Target) {
		return false
	}
	if pa.window != nil && !pa.window.active(at) {
		return false
	}
	return true
}

// Evaluate applies the precedence rules in the package doc.
func (e *Engine) Evaluate(in Input) Decision {
	cp := e.p.Load()
	at := in.At
	if at.IsZero() {
		at = e.clock()
	}
	var best *compiledRule
	bestLevel := -1
	var gated []*compiledRule
	for i := range cp.rules {
		r := &cp.rules[i]
		if !r.applies(&in, at) {
			continue
		}
		if r.verdict == Allow && r.window != nil {
			gated = append(gated, r)
			continue
		}
		switch {
		case r.scope.level > bestLevel:
			best, bestLevel = r, r.scope.level
		case r.scope.level == bestLevel && r.verdict.Rank() > best.verdict.Rank():
			best = r
		}
	}
	if best == nil {
		d := Decision{Verdict: cp.def, Reason: "no risk rule matched"}
		if len(gated) > 0 && cp.def != Block {
			d.Verdict = Allow
			d.RuleID, d.PreAuthID, d.Window = gated[0].ID, gated[0].ID, gated[0].MaintenanceWindow
			d.Scope = gated[0].scope.String()
			d.Reason = "pre-authorized by rule " + gated[0].ID + " in maintenance window " + gated[0].MaintenanceWindow
		}
		return d
	}
	name := best.Name
	if name == "" {
		name = best.ID
	}
	d := Decision{Verdict: best.verdict, RuleID: best.ID, RuleName: name, Scope: best.scope.String(),
		Consequence: best.Consequence, Critical: best.Critical,
		VendorUnknown: best.scope.level == levelVendor && in.Target.Vendor == ""}
	switch best.verdict {
	case Block:
		d.Reason = "blocked by risk rule " + name
	case NeedsApproval:
		d.Reason = "risk rule " + name + " requires approval"
	case NeedsConfirm:
		d.Reason = "risk rule " + name + " requires confirmation"
	default:
		d.Reason = "allowed by risk rule " + name
	}
	if d.Verdict.Held() {
		for _, g := range gated {
			if g.scope.level >= bestLevel {
				d.Verdict = Allow
				d.PreAuthID, d.Window = g.ID, g.MaintenanceWindow
				d.Reason = "risk rule " + name + " pre-authorized by rule " + g.ID + " in maintenance window " + g.MaintenanceWindow
				return d
			}
		}
	}
	if d.Verdict != Allow {
		for i := range cp.preauth {
			pa := &cp.preauth[i]
			if pa.covers(&in, at, d) {
				d.Verdict = Allow
				d.PreAuthID, d.Window = pa.ID, pa.Window
				d.Reason = "risk rule " + name + " pre-authorized by " + pa.ID
				return d
			}
		}
	}
	return d
}
