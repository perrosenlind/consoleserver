// Package contracts holds the shared types and service interfaces used across
// all consoleserver components. It must not import any other internal package.
//
// JSON field names in this package ARE the wire format for the REST API, the
// internal agent API and MCP. Changing them is a breaking change.
package contracts

import (
	"time"
)

// Source identifies who originated an input or action (§16).
type Source string

const (
	SourceWeb      Source = "WEB"
	SourceREST     Source = "REST"
	SourceMCP      Source = "MCP"
	SourceMacro    Source = "MACRO"
	SourceWorkflow Source = "WORKFLOW"
	SourceRFC2217  Source = "RFC2217"
	SourceTCP      Source = "TCP"
	SourceTrigger  Source = "TRIGGER"
	SourceSystem   Source = "SYSTEM"
	SourcePlugin   Source = "PLUGIN" // WASM plugin host calls (§73–75)
)

// Principal is the caller identity attached to every request. In v1 there is
// no authentication: Name is "anonymous". Future auth only changes how a
// Principal is resolved (ADR-006).
type Principal struct {
	Name     string `json:"name"`
	Source   Source `json:"source"`
	ClientID string `json:"client_id,omitempty"` // stable per connection/attachment
	Remote   string `json:"remote,omitempty"`    // remote address
}

// Error is the uniform error envelope body: {"error": Error}.
type Error struct {
	Code    ErrorCode      `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Message }

type ErrorCode string

const (
	ErrNotFound         ErrorCode = "not_found"
	ErrInvalid          ErrorCode = "invalid_argument"
	ErrConflict         ErrorCode = "conflict"
	ErrLocked           ErrorCode = "locked"            // config lock held by another holder
	ErrTXDenied         ErrorCode = "tx_denied"         // TX mode forbids this writer
	ErrRiskBlocked      ErrorCode = "risk_blocked"      // risk policy blocked
	ErrApprovalRequired ErrorCode = "approval_required" // queued for approval; details.approval_id
	ErrResourceLimit    ErrorCode = "resource_limit"    // bounded resource exhausted
	ErrUnavailable      ErrorCode = "unavailable"
	ErrInternal         ErrorCode = "internal"
	ErrForbidden        ErrorCode = "forbidden" // component identity not authorized (mTLS authz)
)

func Errf(code ErrorCode, msg string) *Error { return &Error{Code: code, Message: msg} }

// Page is the cursor-pagination envelope for list endpoints.
type Page[T any] struct {
	Items      []T    `json:"items"`
	NextCursor string `json:"next_cursor,omitempty"`
}

// Timestamps are always UTC on the wire (RFC3339Nano) and internally as
// unix nanoseconds in hot paths.
func Now() time.Time { return time.Now().UTC() }
