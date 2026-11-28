package riskapi

// Wire views and helpers for the web Policy page
// (web/src/features/policy/api.ts).

import (
	"fmt"
	"maps"
	"path"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/redact"
	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Bounds on user-supplied list fields and inline test rules.
const (
	maxPreAuthEntries  = 64
	maxPreAuthEntryLen = 256
	maxRedactionKind   = 64
	maxReplacement     = 256
	maxInlineRules     = 16
	maxInlinePattern   = 4 << 10
)

// PreAuthIDPrefix prefixes the pre-authorization id derived from a window.
const PreAuthIDPrefix = "window:"

// ---- maintenance window pre-authorizations ----

// normalizeWindow drops empty pre-authorization entries.
func normalizeWindow(w *Window) {
	clean := func(in []string) []string {
		var out []string
		for _, s := range in {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	w.PreAuthorizedRuleIDs = clean(w.PreAuthorizedRuleIDs)
	w.PreAuthorizedActions = clean(w.PreAuthorizedActions)
	if len(w.PreAuthorizedSources) == 0 {
		w.PreAuthorizedSources = nil
	}
}

// checkPreAuth validates the window's pre-authorization fields.
func checkPreAuth(w Window) error {
	for _, f := range []struct {
		name string
		vals []string
	}{{"pre_authorized_rule_ids", w.PreAuthorizedRuleIDs}, {"pre_authorized_actions", w.PreAuthorizedActions}} {
		if len(f.vals) > maxPreAuthEntries {
			return restInvalid(f.name, fmt.Sprintf("at most %d entries", maxPreAuthEntries))
		}
		for _, v := range f.vals {
			if v == "" || len(v) > maxPreAuthEntryLen {
				return restInvalid(f.name, fmt.Sprintf("entries must be 1..%d characters", maxPreAuthEntryLen))
			}
		}
	}
	for _, g := range w.PreAuthorizedActions {
		if _, err := path.Match(g, ""); err != nil {
			return restInvalid("pre_authorized_actions", "bad glob "+g)
		}
	}
	if len(w.PreAuthorizedSources) > maxPreAuthEntries {
		return restInvalid("pre_authorized_sources", fmt.Sprintf("at most %d entries", maxPreAuthEntries))
	}
	for _, src := range w.PreAuthorizedSources {
		if !validSource(src) {
			return restInvalid("pre_authorized_sources", "unknown source "+string(src))
		}
	}
	return nil
}

// PreAuthorization derives the window's pre-authorization (id
// PreAuthIDPrefix+window id, gated by the window); ok is false when the
// window pre-authorizes nothing (no rule ids and no actions). Any other
// reader compiling maintenance_windows rows (e.g. a broker-side loader)
// should use it so both processes agree.
func (w Window) PreAuthorization() (risk.PreAuthorization, bool) {
	if len(w.PreAuthorizedRuleIDs) == 0 && len(w.PreAuthorizedActions) == 0 {
		return risk.PreAuthorization{}, false
	}
	return risk.PreAuthorization{
		ID: PreAuthIDPrefix + w.ID, Enabled: true, Window: w.ID,
		RuleIDs: append([]string(nil), w.PreAuthorizedRuleIDs...),
		Actions: append([]string(nil), w.PreAuthorizedActions...),
		Sources: append([]contracts.Source(nil), w.PreAuthorizedSources...),
	}, true
}

// ---- risk rules ----

// ruleView is the REST form of a risk rule: action rules carry the
// "action:" prefix in pattern (kind is still reported), and builtin/vendor
// mark vendor-profile and plugin rules (only enabled and action are patchable).
type ruleView struct {
	RiskRule
	Builtin bool   `json:"builtin"`
	Vendor  string `json:"vendor,omitempty"`
	Warning string `json:"warning,omitempty"`
}

func viewRule(r RiskRule, warn string) ruleView {
	if r.Kind == risk.MatchAction {
		r.Pattern = risk.ActionPrefix + r.Pattern
	}
	v := ruleView{RiskRule: r, Builtin: r.Origin != OriginUser, Warning: warn}
	if r.Origin == OriginVendor {
		if k, id, ok := strings.Cut(r.Scope, ":"); ok && strings.EqualFold(k, "vendor") {
			v.Vendor = id
		}
	}
	return v
}

// ruleInput is a risk rule request body: the read-only view fields are
// accepted (so a GET body can be sent back) and ignored.
type ruleInput struct {
	RiskRule
	Builtin *bool   `json:"builtin,omitempty"`
	Vendor  *string `json:"vendor,omitempty"`
	Warning *string `json:"warning,omitempty"`
}

// viewOnlyRuleKeys are the ruleInput fields that are ignored.
var viewOnlyRuleKeys = map[string]bool{"builtin": true, "vendor": true, "warning": true}

func viewRules(rs []RiskRule) []ruleView {
	out := make([]ruleView, len(rs))
	for i, r := range rs {
		out[i] = viewRule(r, "")
	}
	return out
}

// ---- redaction ----

// checkRedactionRule validates a stored redaction rule.
func checkRedactionRule(r RedactionRule) error {
	if len(r.Kind) > maxRedactionKind || hasCtl(r.Kind) {
		return restInvalid("kind", fmt.Sprintf("at most %d printable characters", maxRedactionKind))
	}
	if len(r.Replacement) > maxReplacement || hasCtl(r.Replacement) {
		return restInvalid("replacement", fmt.Sprintf("at most %d printable characters", maxReplacement))
	}
	return checkRedaction(r.RedactionRule)
}

func hasCtl(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

// inlineRules validates unsaved test rules and returns them enabled, with
// default scope, name and a synthetic id.
func inlineRules(in []RedactionRule) ([]contracts.RedactionRule, error) {
	if len(in) > maxInlineRules {
		return nil, restInvalid("rules", fmt.Sprintf("at most %d rules", maxInlineRules))
	}
	out := make([]contracts.RedactionRule, 0, len(in))
	for i, r := range in {
		f := fmt.Sprintf("rules[%d]", i)
		if len(r.Pattern) > maxInlinePattern {
			return nil, restInvalid(f+".pattern", "too long")
		}
		c := r.RedactionRule
		c.ID, c.Enabled = fmt.Sprintf("inline.%d", i), true
		if strings.TrimSpace(c.Name) == "" {
			c.Name = c.ID
		}
		if c.Scope == "" {
			c.Scope = "global"
		}
		if err := checkRedaction(c); err != nil { // compiles pattern and scope
			return nil, restInvalid(f, err.Error())
		}
		out = append(out, c)
	}
	return out, nil
}

// RedactTest masks text with the live rule set plus optional unsaved rules
// and reports how many masks were inserted.
func (s *Service) RedactTest(text string, t redact.Target, extra []RedactionRule) (string, int, error) {
	rs := s.rs.Load()
	if len(extra) > 0 {
		inl, err := inlineRules(extra)
		if err != nil {
			return "", 0, err
		}
		all := append(append([]contracts.RedactionRule(nil), s.snap.Load().compiled...), inl...)
		if rs, err = redact.Compile(all, s.d.RedactOptions); err != nil {
			return "", 0, restInvalid("rules", err.Error())
		}
	}
	out := rs.RedactString(text, t)
	repl := string(rs.Replacement())
	n := 0
	if repl != "" {
		n = max(strings.Count(out, repl)-strings.Count(text, repl), 0)
	}
	return out, n, nil
}

// ---- approvals ----

// approvalView hoists the decision comment and time out of Context and adds
// the deciding rule's name.
type approvalView struct {
	contracts.Approval
	RuleName  string     `json:"rule_name,omitempty"`
	Comment   string     `json:"comment,omitempty"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
	Warning   string     `json:"warning,omitempty"`
}

// Context keys DBStore.Decide records.
const (
	ctxComment   = "comment"
	ctxDecidedAt = "decided_at"
)

// ruleNames maps rule id → name for the current policy.
func (s *Service) ruleNames() map[string]string {
	sn := s.snap.Load()
	m := make(map[string]string, len(sn.user)+len(sn.source))
	for _, r := range sn.user {
		m[r.ID] = r.Name
	}
	for _, r := range sn.source {
		m[r.ID] = r.Name
	}
	return m
}

// ruleName returns the name of rule id ("" when unknown).
func (s *Service) ruleName(id string) string {
	r, err := s.Rule(id)
	if err != nil {
		return ""
	}
	return r.Name
}

// viewApproval never mutates a's Context (the hub shares it between
// subscribers).
func viewApproval(a contracts.Approval, ruleName, warn string) approvalView {
	v := approvalView{Approval: a, RuleName: ruleName, Warning: warn}
	_, hc := a.Context[ctxComment]
	_, hd := a.Context[ctxDecidedAt]
	if !hc && !hd {
		return v
	}
	ctx := maps.Clone(a.Context)
	if c, ok := ctx[ctxComment].(string); ok {
		v.Comment = c
		delete(ctx, ctxComment)
	}
	if d, ok := ctx[ctxDecidedAt].(string); ok {
		if t, err := time.Parse(time.RFC3339Nano, d); err == nil {
			v.DecidedAt = &t
			delete(ctx, ctxDecidedAt)
		}
	}
	if len(ctx) == 0 {
		ctx = nil
	}
	v.Context = ctx
	return v
}

func (s *Service) viewApprovals(as []contracts.Approval) []approvalView {
	names := s.ruleNames()
	out := make([]approvalView, len(as))
	for i, a := range as {
		out[i] = viewApproval(a, names[a.RuleID], "")
	}
	return out
}
