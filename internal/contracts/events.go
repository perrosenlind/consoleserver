package contracts

import "time"

// Event is a system-level event (event service): triggers, health, audit, locks.
type Event struct {
	ID        string         `json:"id"`
	TS        time.Time      `json:"ts"`
	Severity  string         `json:"severity"` // debug, info, notice, warning, error, critical
	Category  string         `json:"category"` // audit, trigger, health, usb, lock, workflow, risk, syslog
	Type      string         `json:"type"`
	Message   string         `json:"message"`
	SessionID string         `json:"session_id,omitempty"`
	AdapterID string         `json:"adapter_id,omitempty"`
	DeviceID  string         `json:"device_id,omitempty"`
	Source    Source         `json:"source,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
}

// RiskAction is what a matched risk rule demands (§43).
type RiskAction string

const (
	RiskBlock    RiskAction = "block"
	RiskApproval RiskAction = "approval"
	RiskAllow    RiskAction = "allow"
	// RiskConfirm: an interactive (WEB/RFC2217/TCP) user who typed the line
	// confirms it in-pane; automation sources get an approval instead.
	RiskConfirm RiskAction = "confirm"
)

type RiskRule struct {
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Pattern string     `json:"pattern"` // regex
	Scope   string     `json:"scope"`   // global | vendor:<id> | device:<id> | profile:<id>
	Action  RiskAction `json:"action"`
	// Sources the action applies to; empty = all. Automation sources may be
	// pre-authorized (Action=allow) only inside maintenance windows if set.
	Sources           []Source `json:"sources,omitempty"`
	MaintenanceWindow string   `json:"maintenance_window,omitempty"`
	Enabled           bool     `json:"enabled"`
	// Consequence is a short human description of what the command does
	// ("wipes the configuration"), shown in confirmation prompts.
	Consequence string `json:"consequence,omitempty"`
	// Critical rules (confirm/approval) need the device name (or "RUN" when
	// the device is unknown) typed to confirm interactively.
	Critical bool `json:"critical,omitempty"`
}

type ApprovalState string

const (
	ApprovalPending  ApprovalState = "pending"
	ApprovalApproved ApprovalState = "approved"
	ApprovalDenied   ApprovalState = "denied"
	ApprovalExpired  ApprovalState = "expired"
)

type Approval struct {
	ID        string         `json:"id"`
	CreatedAt time.Time      `json:"created_at"`
	ExpiresAt time.Time      `json:"expires_at"`
	State     ApprovalState  `json:"state"`
	Source    Source         `json:"source"`
	SessionID string         `json:"session_id,omitempty"`
	DeviceID  string         `json:"device_id,omitempty"`
	Action    string         `json:"action"`            // e.g. "send", "config.apply"
	Command   string         `json:"command,omitempty"` // redacted
	RuleID    string         `json:"rule_id"`
	Context   map[string]any `json:"context,omitempty"`
	DecidedBy string         `json:"decided_by,omitempty"`
}

// RedactionRule masks secrets in logged TX/RX (§21).
type RedactionRule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Pattern string `json:"pattern"` // regex; capture group 1 (if any) is masked, else whole match
	Scope   string `json:"scope"`   // global | vendor:<id> | profile:<id>
	Enabled bool   `json:"enabled"`
}
