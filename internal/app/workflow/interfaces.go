package workflow

import (
	"context"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// This file collects every dependency injected into the engine. All are
// optional except where noted; a step whose node needs a missing dependency
// fails with an "unavailable" error. Dry-run only calls methods documented
// as read-only.

// EventSink receives workflow events (Category "workflow"). Emit MUST NOT
// block: implementations buffer with a bound and drop/count on overflow.
type EventSink interface {
	Emit(e contracts.Event)
}

// SecretResolver resolves a secret reference (the value of a "secret" input)
// to its plaintext. The plaintext is only held in memory for the duration of
// the step and is masked in every persisted/emitted artifact.
type SecretResolver interface {
	ResolveSecret(ctx context.Context, ref string) (string, error)
}

// DeviceResolver maps devices and groups to sessions.
type DeviceResolver interface {
	// LookupDevice returns the device record (read-only; used by dry-run).
	LookupDevice(ctx context.Context, deviceID string) (contracts.Device, error)
	// GroupMembers returns the device ids of a device group (read-only).
	GroupMembers(ctx context.Context, group string) ([]string, error)
	// SessionFor returns the broker session id to use for a device, opening a
	// session if necessary (side effect; never called by dry-run).
	SessionFor(ctx context.Context, deviceID string) (string, error)
}

// ScriptRunner runs a library script (§39).
type ScriptRunner interface {
	RunScript(ctx context.Context, req ScriptRequest) (ScriptResult, error)
}

type ScriptRequest struct {
	ScriptID  string              `json:"script_id"`
	Args      map[string]any      `json:"args,omitempty"`
	Timeout   time.Duration       `json:"timeout,omitempty"`
	Principal contracts.Principal `json:"principal"`
}

type ScriptResult struct {
	ExitCode int            `json:"exit_code"`
	Stdout   string         `json:"stdout"`
	Stderr   string         `json:"stderr"`
	Outputs  map[string]any `json:"outputs,omitempty"` // structured return values
}

// ToolRunner runs a network tool (§48): ping, traceroute, dns, port_check, ...
type ToolRunner interface {
	RunTool(ctx context.Context, req ToolRequest) (ToolResult, error)
}

type ToolRequest struct {
	Tool      string              `json:"tool"`
	Target    string              `json:"target,omitempty"`
	Interface string              `json:"interface,omitempty"`
	Args      map[string]any      `json:"args,omitempty"`
	Timeout   time.Duration       `json:"timeout,omitempty"`
	Principal contracts.Principal `json:"principal"`
}

type ToolResult struct {
	Success bool           `json:"success"`
	Output  string         `json:"output"`
	Data    map[string]any `json:"data,omitempty"`
}

// TransferRunner performs client file transfers (§61).
type TransferRunner interface {
	Transfer(ctx context.Context, req TransferRequest) (TransferResult, error)
}

type TransferRequest struct {
	Protocol   string              `json:"protocol"`  // tftp | ftp | sftp | scp
	Direction  string              `json:"direction"` // get (device→store) | put (store→device)
	Host       string              `json:"host"`
	Port       int                 `json:"port,omitempty"`
	Username   string              `json:"username,omitempty"`
	Password   string              `json:"-"` // resolved secret; never serialized
	RemotePath string              `json:"remote_path"`
	LocalPath  string              `json:"local_path"` // relative to the file store
	Interface  string              `json:"interface,omitempty"`
	Timeout    time.Duration       `json:"timeout,omitempty"`
	Principal  contracts.Principal `json:"principal"`
}

type TransferResult struct {
	Bytes     int64  `json:"bytes"`
	LocalPath string `json:"local_path"`
	SHA256    string `json:"sha256,omitempty"`
}

// ConfigManager captures and deploys device configurations (§62–66).
// Deploy implementations must perform the mandatory pre-change backup.
type ConfigManager interface {
	Capture(ctx context.Context, req ConfigCaptureRequest) (ConfigCaptureResult, error)
	Deploy(ctx context.Context, req ConfigDeployRequest) (ConfigDeployResult, error)
}

// ConfigPreviewer is optionally implemented by a ConfigManager; dry-run uses
// it (read-only) to list the commands a deploy would send.
type ConfigPreviewer interface {
	PreviewDeploy(ctx context.Context, req ConfigDeployRequest) (ConfigPreview, error)
}

type ConfigCaptureRequest struct {
	DeviceID  string              `json:"device_id,omitempty"`
	SessionID string              `json:"session_id,omitempty"`
	Method    string              `json:"method,omitempty"` // vendor procedure name; "" = default
	Principal contracts.Principal `json:"principal"`
}

type ConfigCaptureResult struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256,omitempty"`
}

type ConfigDeployRequest struct {
	DeviceID   string              `json:"device_id,omitempty"`
	SessionID  string              `json:"session_id,omitempty"`
	ConfigPath string              `json:"config_path"`
	Verify     []string            `json:"verify,omitempty"`
	Rollback   bool                `json:"rollback"`
	Principal  contracts.Principal `json:"principal"`
}

type ConfigDeployResult struct {
	BackupPath string `json:"backup_path"`
	Applied    bool   `json:"applied"`
	Verified   bool   `json:"verified"`
	RolledBack bool   `json:"rolled_back"`
	Commands   int    `json:"commands"`
}

type ConfigPreview struct {
	Commands []string `json:"commands"`
	Diff     string   `json:"diff,omitempty"`
}

// Notifier delivers notifications (§42).
type Notifier interface {
	Notify(ctx context.Context, n Notification) error
}

type Notification struct {
	Channel  string         `json:"channel"` // notifier target id (webhook/ntfy)
	Title    string         `json:"title"`
	Message  string         `json:"message"`
	Severity string         `json:"severity,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
}

// ApprovalGate integrates with the approval queue (§44). WaitApproval has the
// same signature as macro.ApprovalWaiter, so one gate serves both TX
// approvals (approval_required from Broker.Send) and approval nodes.
type ApprovalGate interface {
	// RequestApproval files a new approval and returns its id.
	RequestApproval(ctx context.Context, req ApprovalRequest) (string, error)
	// WaitApproval blocks until the approval is decided or ctx ends.
	WaitApproval(ctx context.Context, approvalID string) (contracts.ApprovalState, error)
}

type ApprovalRequest struct {
	RunID      string         `json:"run_id"`
	StepID     string         `json:"step_id"`
	WorkflowID string         `json:"workflow_id"`
	Action     string         `json:"action"` // "workflow.approval"
	Message    string         `json:"message"`
	DeviceID   string         `json:"device_id,omitempty"`
	Context    map[string]any `json:"context,omitempty"`
	ExpiresIn  time.Duration  `json:"expires_in"`
}

// DefinitionStore loads workflow definitions (for sub_workflow; read-only).
type DefinitionStore interface {
	GetDefinition(ctx context.Context, id string) (*Definition, error)
}

// RiskEvaluator classifies a command against risk rules (§43). Read-only.
type RiskEvaluator interface {
	Evaluate(command, vendor, deviceID string) []RiskMatch
}

type RiskMatch struct {
	RuleID string               `json:"rule_id"`
	Name   string               `json:"name"`
	Action contracts.RiskAction `json:"action"`
}

// RunStore persists run state. Implementations must store a deep copy.
type RunStore interface {
	SaveRun(ctx context.Context, r *Run) error
	GetRun(ctx context.Context, id string) (*Run, error)
	ListRuns(ctx context.Context, f RunFilter) ([]*Run, error)
}

// RunFilter selects runs; zero fields match everything. Results are newest
// first and bounded by Limit (default 100).
type RunFilter struct {
	WorkflowID string
	Unfinished bool // queued or running only
	Limit      int
}
