package trigger

import (
	"context"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// SessionBroker is the subset of contracts.Broker the engine needs to watch
// console streams. contracts.Broker satisfies it.
type SessionBroker interface {
	ListSessions(ctx context.Context) ([]contracts.Session, error)
	Attach(ctx context.Context, id string, p contracts.Principal, fromSeq uint64, interactive bool) (contracts.Subscription, error)
}

// SessionInfo is the scope-relevant context of a console session (or of a
// syslog host resolved to a device).
type SessionInfo struct {
	SessionID string   `json:"session_id,omitempty"`
	AdapterID string   `json:"adapter_id,omitempty"`
	DeviceID  string   `json:"device_id,omitempty"`
	Groups    []string `json:"groups,omitempty"`
	Vendor    string   `json:"vendor,omitempty"`
}

// SessionResolver maps a session to adapter/device/groups/vendor. Without a
// resolver, serial sessions use Target as AdapterID and nothing else.
type SessionResolver interface {
	ResolveSession(ctx context.Context, s contracts.Session) (SessionInfo, error)
}

// HostResolver optionally maps a syslog host to a device so device/group/
// vendor scopes also apply to syslog triggers.
type HostResolver interface {
	ResolveHost(ctx context.Context, host string) (SessionInfo, bool)
}

// SyslogMessage is one received syslog message.
type SyslogMessage struct {
	TS       time.Time `json:"ts"`
	Host     string    `json:"host"`
	Facility int       `json:"facility"`
	Severity int       `json:"severity"` // 0 emerg .. 7 debug
	App      string    `json:"app,omitempty"`
	Msg      string    `json:"msg"`
	Raw      string    `json:"raw,omitempty"`
}

// SyslogSource yields received syslog messages. The channel is closed when
// ctx ends (or the source fails; the engine then re-subscribes with backoff).
// The source must not block its receiver on a slow engine: it should drop.
type SyslogSource interface {
	Messages(ctx context.Context) (<-chan SyslogMessage, error)
}

// VendorPattern is a vendor-provided trigger pattern (from vendor profiles).
type VendorPattern struct {
	Vendor   string `json:"vendor"`
	Category string `json:"category"` // kernel_panic, ha_failover, link_down, crash, reboot, ...
	Name     string `json:"name"`
	Regex    string `json:"regex"`
}

// VendorPatternProvider supplies vendor patterns. Called lazily per vendor;
// results are cached until Engine.ReloadVendorPatterns.
type VendorPatternProvider interface {
	VendorPatterns(vendor string) []VendorPattern
}

// Persister stores trigger definitions durably (optional).
type Persister interface {
	LoadTriggers(ctx context.Context) ([]Trigger, error)
	SaveTrigger(ctx context.Context, t Trigger) error
	DeleteTrigger(ctx context.Context, id string) error
}

// Notifier delivers an event to a notification target (implemented by
// internal/app/notify).
type Notifier interface {
	Notify(ctx context.Context, targetID string, ev contracts.Event) error
}

// Bookmarker creates session bookmarks (contracts.Broker satisfies it).
type Bookmarker interface {
	AddBookmark(ctx context.Context, id string, comment string, p contracts.Principal) (contracts.Bookmark, error)
}

// LoggingControl toggles session logging (contracts.Broker satisfies it).
type LoggingControl interface {
	GetSession(ctx context.Context, id string) (contracts.Session, error)
	SetLogging(ctx context.Context, id string, on bool, p contracts.Principal) error
}

// PcapRequest asks the capture service to start (or snapshot) a capture.
// With Pre > 0 the capture service includes its disk-backed pre-trigger
// ring (§41) from TS-Pre; capture continues until TS+Post.
type PcapRequest struct {
	Interface string        `json:"interface"`
	Filter    string        `json:"filter,omitempty"` // BPF
	TS        time.Time     `json:"ts"`
	Pre       time.Duration `json:"pre"`
	Post      time.Duration `json:"post"`
	MaxBytes  int64         `json:"max_bytes,omitempty"`
	Reason    string        `json:"reason"`
	TriggerID string        `json:"trigger_id"`
	Principal contracts.Principal
}

// PcapStarter is implemented by the PCAP service (agent-mediated).
type PcapStarter interface {
	StartPcap(ctx context.Context, req PcapRequest) (captureID string, err error)
}

// MacroRunner runs a macro against a session.
type MacroRunner interface {
	RunMacro(ctx context.Context, macroID, sessionID string, vars map[string]string, p contracts.Principal) (runID string, err error)
}

// WorkflowRunRequest starts a workflow from a trigger.
type WorkflowRunRequest struct {
	WorkflowID string         `json:"workflow_id"`
	Inputs     map[string]any `json:"inputs,omitempty"`
	Trigger    map[string]any `json:"trigger"` // fire context: trigger_id, session_id, line, match, groups, ...
	Principal  contracts.Principal
}

// WorkflowRunner starts workflows.
type WorkflowRunner interface {
	RunWorkflow(ctx context.Context, req WorkflowRunRequest) (runID string, err error)
}

// ExportRequest exports a session log range (console incident window).
type ExportRequest struct {
	SessionID string    `json:"session_id"`
	AdapterID string    `json:"adapter_id,omitempty"`
	From      time.Time `json:"from"`
	To        time.Time `json:"to"`
	Format    string    `json:"format"` // text | raw | csl
	Name      string    `json:"name"`
}

// LogExporter is implemented by the broker log service: it reads the on-disk
// .csl segments for the range and writes an export file, returning its ref
// (e.g. a path below files/exports/). Background logging is off by default
// (§16), so implementers must fill the part of [From,To) not covered by log
// segments from the broker session ring (architecture §11: pre-trigger =
// segments + ring); otherwise the pre-trigger window is empty.
type LogExporter interface {
	ExportLog(ctx context.Context, req ExportRequest) (ref string, err error)
}
