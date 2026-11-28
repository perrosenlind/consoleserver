package riskapi

import (
	"context"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Rule origins.
const (
	OriginUser   = "user"   // stored in risk_rules, fully editable
	OriginVendor = "vendor" // from vendor profiles (and global defaults); only enabled and action are patchable
	OriginPlugin = "plugin" // from plugins; only enabled and action are patchable
)

// RiskRule is the risk_rules table body and the REST representation.
//
// The JSON is a superset of risk.Rule (and therefore of contracts.RiskRule):
// "kind" is the numeric risk.MatchKind (0 = TX line, 1 = action name) and
// "pattern" is the bare regex (no "action:" prefix), so a row decodes
// directly into risk.Rule. Rows with origin vendor/plugin mirror a rule
// supplied by a RuleSource; their "id" is that rule's id
// (the row id differs). Every source rule is materialized as such a row on
// each rebuild, so the table holds the complete rule set. Readers compiling the table must treat a disabled
// maintenance window as never open.
type RiskRule struct {
	contracts.RiskRule
	Kind        risk.MatchKind `json:"kind"`
	Priority    int            `json:"priority"` // higher is listed (and tie-broken) first
	Description string         `json:"description,omitempty"`
	Origin      string         `json:"origin,omitempty"`
	// Overridden marks a vendor/plugin row whose enabled state or action was
	// set by the user (DELETE reverts it to the source default).
	Overridden bool `json:"overridden,omitempty"`
	// ActionOverride is the user's action for a vendor/plugin rule ("" =
	// the source default action, which Action then holds).
	ActionOverride contracts.RiskAction `json:"action_override,omitempty"`
	CreatedAt      time.Time            `json:"created_at,omitzero"`
	UpdatedAt      time.Time            `json:"updated_at,omitzero"`
}

// Rule converts to the engine type.
func (r RiskRule) Rule() risk.Rule { return risk.Rule{RiskRule: r.RiskRule, Kind: r.Kind} }

// RedactionRule is the redaction_rules table body (superset of
// contracts.RedactionRule).
//
// Kind and Replacement are stored for the web UI; the redact engine applies
// one global mask (redact.Options.Replacement), so a per-rule Replacement is
// informational only.
type RedactionRule struct {
	contracts.RedactionRule
	Kind        string    `json:"kind,omitempty"`
	Replacement string    `json:"replacement,omitempty"`
	Description string    `json:"description,omitempty"`
	CreatedAt   time.Time `json:"created_at,omitzero"`
	UpdatedAt   time.Time `json:"updated_at,omitzero"`
}

// Window is the maintenance_windows table body: a risk.Window plus enabled.
// A disabled window is never open.
//
// The pre_authorized_* fields become one risk.PreAuthorization (id
// "window:<id>", gated by this window) when rule ids or actions are set:
// while the window is open, approval verdicts of those rules (or action
// globs), optionally only for the listed sources, turn into allow.
type Window struct {
	risk.Window
	Enabled              bool               `json:"enabled"`
	PreAuthorizedRuleIDs []string           `json:"pre_authorized_rule_ids,omitempty"`
	PreAuthorizedActions []string           `json:"pre_authorized_actions,omitempty"`
	PreAuthorizedSources []contracts.Source `json:"pre_authorized_sources,omitempty"`
	Description          string             `json:"description,omitempty"`
	Active               bool               `json:"active"` // computed on read
	CreatedAt            time.Time          `json:"created_at,omitzero"`
	UpdatedAt            time.Time          `json:"updated_at,omitzero"`
}

// RuleSource supplies extra (vendor-profile, plugin) risk rules. Rule ids
// must be unique across sources.
type RuleSource func(ctx context.Context) ([]risk.Rule, error)

// RedactionSource supplies extra (vendor default) redaction rules.
type RedactionSource func(ctx context.Context) ([]contracts.RedactionRule, error)

// PolicyReloader tells the broker to reload the policy tables (the
// integrator implements it with POST /broker/v1/policy/reload).
type PolicyReloader interface {
	ReloadPolicy(ctx context.Context) error
}

// ApprovalNotifier delivers a decision made through the API (the integrator
// forwards decisions for session-held TX to the broker).
type ApprovalNotifier interface {
	NotifyDecision(ctx context.Context, a contracts.Approval) error
}

// Resolver maps a session and/or device to the risk scope target.
type Resolver func(ctx context.Context, sessionID, deviceID string) (risk.Target, error)

// MatchedRule is one rule matching an evaluated input.
type MatchedRule struct {
	RuleID     string               `json:"rule_id"`
	Name       string               `json:"name,omitempty"`
	Action     contracts.RiskAction `json:"action"`
	Scope      string               `json:"scope,omitempty"`
	Origin     string               `json:"origin,omitempty"`
	Window     string               `json:"maintenance_window,omitempty"`
	WindowOpen bool                 `json:"window_open,omitempty"`
}

// EvalRequest is POST /risk-rules/evaluate.
type EvalRequest struct {
	Text      string           `json:"text"`
	SessionID string           `json:"session_id,omitempty"`
	DeviceID  string           `json:"device_id,omitempty"`
	Source    contracts.Source `json:"source,omitempty"` // default: caller's source
	Kind      string           `json:"kind,omitempty"`   // "line" (default) | "action"
	Vendor    string           `json:"vendor,omitempty"` // override resolved target
	Profile   string           `json:"profile,omitempty"`
}

// EvalResult is the side-effect free policy decision.
type EvalResult struct {
	Action       contracts.RiskAction `json:"action"`
	RuleID       string               `json:"rule_id,omitempty"`
	Reason       string               `json:"reason,omitempty"`
	Scope        string               `json:"scope,omitempty"`
	Window       string               `json:"window,omitempty"`
	PreAuthID    string               `json:"pre_auth_id,omitempty"`
	Line         string               `json:"line,omitempty"` // deciding line of a multi-line text
	Target       risk.Target          `json:"target"`
	MatchedRules []MatchedRule        `json:"matched_rules"`
}

func actionOf(v risk.Verdict) contracts.RiskAction { return v.Action() }
