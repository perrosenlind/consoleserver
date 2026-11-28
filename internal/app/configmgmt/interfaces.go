package configmgmt

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Reason records why a configuration was captured.
type Reason string

const (
	ReasonManual    Reason = "manual"
	ReasonPreChange Reason = "pre-change"
	ReasonScheduled Reason = "scheduled"
	// ReasonCandidate marks a stored candidate (a config submitted for deploy).
	ReasonCandidate Reason = "candidate"
)

func (r Reason) valid() bool {
	switch r {
	case ReasonManual, ReasonPreChange, ReasonScheduled, ReasonCandidate:
		return true
	}
	return false
}

// ConfigMeta is the metadata stored next to every configuration file.
type ConfigMeta struct {
	ID         string                `json:"id"`
	DeviceID   string                `json:"device_id"`
	Vendor     string                `json:"vendor"`
	Platform   string                `json:"platform,omitempty"`
	Method     contracts.SessionKind `json:"method"` // serial | ssh | telnet; "upload" for candidates
	SessionID  string                `json:"session_id,omitempty"`
	Reason     Reason                `json:"reason"`
	ChangeID   string                `json:"change_id,omitempty"` // pre-change backups/candidates link to their change
	SHA256     string                `json:"sha256"`
	Size       int64                 `json:"size"`
	Lines      int                   `json:"lines"`
	CapturedAt time.Time             `json:"captured_at"`
	CapturedBy string                `json:"captured_by,omitempty"` // principal name
	Path       string                `json:"path,omitempty"`        // relative to the files root
}

// ConfigStore persists configuration files and metadata
// (files/configs/<device>/<ts>-<kind>.conf + .json).
type ConfigStore interface {
	// Put stores r as a new config; ID, SHA256, Size, Lines and Path are filled.
	Put(ctx context.Context, meta ConfigMeta, r io.Reader) (ConfigMeta, error)
	Get(ctx context.Context, id string) (ConfigMeta, error)
	Open(ctx context.Context, id string) (io.ReadCloser, error)
	// List returns newest first. deviceID "" = all devices.
	List(ctx context.Context, deviceID, cursor string, limit int) (contracts.Page[ConfigMeta], error)
	// Latest returns the newest non-candidate capture of a device.
	Latest(ctx context.Context, deviceID string) (ConfigMeta, error)
	// TempDir is a disk-backed directory for in-flight captures (never tmpfs).
	TempDir() string
}

// ChangeStore persists change records.
type ChangeStore interface {
	Create(ctx context.Context, c *Change) error
	Update(ctx context.Context, c *Change) error
	Get(ctx context.Context, id string) (*Change, error)
	List(ctx context.Context, deviceID, cursor string, limit int) (contracts.Page[*Change], error)
}

// DiffResult is the output of a Differ.
type DiffResult struct {
	Unified     string `json:"unified"`
	Added       int    `json:"added"`
	Removed     int    `json:"removed"`
	Unchanged   int    `json:"unchanged"`
	Approximate bool   `json:"approximate,omitempty"` // fell back to a set diff
	Truncated   bool   `json:"truncated,omitempty"`
}

// Differ produces a line diff (§59 provides a richer one; LineDiffer is the fallback).
type Differ interface {
	Diff(ctx context.Context, oldName string, old io.Reader, newName string, new io.Reader) (DiffResult, error)
}

// RiskInput is one command to evaluate (§43).
type RiskInput struct {
	DeviceID  string           `json:"device_id"`
	Vendor    string           `json:"vendor"`
	SessionID string           `json:"session_id,omitempty"`
	Source    contracts.Source `json:"source"`
	Command   string           `json:"command"`
}

// RiskDecision is the verdict for one command.
type RiskDecision struct {
	Action contracts.RiskAction `json:"action"`
	RuleID string               `json:"rule_id,omitempty"`
	Reason string               `json:"reason,omitempty"`
}

// RiskEvaluator evaluates commands against risk rules (§43–45, maintenance
// windows included). The risk service implements it.
type RiskEvaluator interface {
	Evaluate(ctx context.Context, in RiskInput) (RiskDecision, error)
}

// Approvals is the approval queue (§44).
type Approvals interface {
	Request(ctx context.Context, a contracts.Approval) (contracts.Approval, error)
	Get(ctx context.Context, id string) (contracts.Approval, error)
}

// Redactor masks secrets in text stored in change records (§21).
type Redactor interface {
	Redact(vendor, text string) string
}

// PingResult is the result of a ping check.
type PingResult struct {
	Sent     int           `json:"sent"`
	Received int           `json:"received"`
	RTT      time.Duration `json:"rtt,omitempty"`
}

// ToolRunner runs network tools on behalf of the app (§48; the host agent
// executes them).
type ToolRunner interface {
	Ping(ctx context.Context, target string, count int, timeout time.Duration) (PingResult, error)
}

// Dialer opens TCP connections for the SSH-reachable check.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (io.ReadWriteCloser, error)
}

// DeviceSessions resolves the sessions that reach a device, most reliable
// first (serial before SSH/Telnet). Used to choose the rollback path.
type DeviceSessions interface {
	SessionsForDevice(ctx context.Context, deviceID string) ([]contracts.Session, error)
}

// DeviceDirectory resolves device inventory (vendor/platform) when a request
// does not name the vendor.
type DeviceDirectory interface {
	GetDevice(ctx context.Context, id string) (contracts.Device, error)
}

// EventSink receives audit/system events.
type EventSink interface {
	Emit(ctx context.Context, e contracts.Event)
}

func asContractErr(err error) (*contracts.Error, bool) {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce, true
	}
	return nil, false
}

func errCode(err error) contracts.ErrorCode {
	if ce, ok := asContractErr(err); ok {
		return ce.Code
	}
	return contracts.ErrInternal
}

func wrapErr(code contracts.ErrorCode, msg string, err error) *contracts.Error {
	if ce, ok := asContractErr(err); ok {
		return &contracts.Error{Code: ce.Code, Message: msg + ": " + ce.Message, Details: ce.Details}
	}
	if err != nil {
		msg += ": " + err.Error()
	}
	return contracts.Errf(code, msg)
}
