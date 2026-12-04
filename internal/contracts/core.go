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

// Principal is the caller identity attached to every request (ADR-006,
// ADR-028). HTTP requests carry an authenticated user: Name is the username,
// UserID/Role/AuthMethod/Provider are set. In-process callers (workflows,
// macros, triggers, plugins, SYSTEM) carry no UserID and are authorized by
// Source. "anonymous" only appears on the unauthenticated public routes.
type Principal struct {
	Name     string `json:"name"`
	Source   Source `json:"source"`
	ClientID string `json:"client_id,omitempty"` // stable per connection/attachment
	Remote   string `json:"remote,omitempty"`    // remote address

	UserID     string     `json:"user_id,omitempty"`     // users.id (ULID); empty for in-process principals
	Role       Role       `json:"role,omitempty"`        // effective role (token roles are capped by the user's role)
	AuthMethod AuthMethod `json:"auth_method,omitempty"` // how this request was authenticated
	Provider   string     `json:"provider,omitempty"`    // identity provider id ("local", later "ldap-corp", ...)
}

// Role is a coarse authorization role (ADR-028). Ordered: viewer < operator < admin.
type Role string

const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleAdmin    Role = "admin"
)

// Rank orders roles (0 = unknown/none).
func (r Role) Rank() int {
	switch r {
	case RoleViewer:
		return 1
	case RoleOperator:
		return 2
	case RoleAdmin:
		return 3
	}
	return 0
}

// AtLeast reports whether r grants at least min. Unknown roles grant nothing.
func (r Role) AtLeast(min Role) bool { return r.Rank() > 0 && r.Rank() >= min.Rank() }

// AuthMethod says how a principal was authenticated (ADR-028).
type AuthMethod string

const (
	AuthPassword        AuthMethod = "password"         // web session started with a password only
	AuthPasskey         AuthMethod = "passkey"          // web session started with a passkey only
	AuthPasswordPasskey AuthMethod = "password+passkey" // password then passkey second factor
	AuthToken           AuthMethod = "token"            // API bearer token
	AuthExternal        AuthMethod = "external"         // reserved: SAML/OIDC redirect providers
)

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
	ErrForbidden        ErrorCode = "forbidden"       // caller not authorized (mTLS authz or user role, ADR-028)
	ErrUnauthenticated  ErrorCode = "unauthenticated" // HTTP 401: no/expired session or token (ADR-028)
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
