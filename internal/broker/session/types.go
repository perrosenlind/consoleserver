// Package session implements the broker's session manager (contracts.Broker):
// one session per physical serial port, sessions independent of clients,
// upstream pumps with resume, a per-session bounded FIFO TX queue feeding the
// policy pipeline, TX modes, configuration locks, attachments and logging
// policy (ADR-001..004).
package session

import (
	"context"
	"log/slog"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/broker/store"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Action is a TX policy verdict.
type Action int

const (
	Allow Action = iota
	Block
	NeedsApproval
)

func (a Action) String() string {
	switch a {
	case Allow:
		return "allow"
	case Block:
		return "block"
	case NeedsApproval:
		return "needs_approval"
	}
	return "unknown"
}

// Decision is the result of a TXFilter. For NeedsApproval, ApprovalID (if the
// filter queued one) is returned to the caller in the error details.
type Decision struct {
	Action     Action
	RuleID     string
	Reason     string
	ApprovalID string
	// Err, when set for Block/NeedsApproval, is returned to the caller as
	// is (it carries policy-specific details such as pending_approval_id).
	Err *contracts.Error
	// Audited: the filter emitted its own audit event for this decision
	// (with richer data), so the session does not emit tx.blocked /
	// tx.approval_required as well.
	Audited bool
}

// SessionInfo is the lightweight view of a session handed to TX filters.
type SessionInfo struct {
	ID        string
	Kind      contracts.SessionKind
	Target    string
	AdapterID string // serial only
	TXMode    contracts.TXMode
	TXOwner   string
}

// TXFilter is a pluggable policy hook (risk rules, approvals ...) run by the
// session's TX worker after the built-in TX-mode check, in configuration
// order. The first non-Allow decision wins. Check must honour ctx.
type TXFilter interface {
	Check(ctx context.Context, s SessionInfo, req contracts.TXRequest) (Decision, error)
}

// TXFilterFunc adapts a function to TXFilter.
type TXFilterFunc func(ctx context.Context, s SessionInfo, req contracts.TXRequest) (Decision, error)

func (f TXFilterFunc) Check(ctx context.Context, s SessionInfo, req contracts.TXRequest) (Decision, error) {
	return f(ctx, s, req)
}

// AdapterInfo is what the broker needs to open a serial session for an adapter id.
type AdapterInfo struct {
	ID                string
	Key               string // agent port key (AdapterIdentity.Key)
	Name              string
	Settings          contracts.SerialSettings
	BackgroundLogging bool
}

// AdapterResolver maps an adapter id (session Target) to agent port info.
type AdapterResolver interface {
	ResolveAdapter(ctx context.Context, adapterID string) (AdapterInfo, error)
}

// IdentityResolver treats the adapter id as the agent port key, with default
// settings and background logging off. Useful for development and tests.
type IdentityResolver struct{}

func (IdentityResolver) ResolveAdapter(_ context.Context, id string) (AdapterInfo, error) {
	if id == "" {
		return AdapterInfo{}, contracts.Errf(contracts.ErrInvalid, "adapter id required")
	}
	return AdapterInfo{ID: id, Key: id, Name: id, Settings: contracts.DefaultSerialSettings()}, nil
}

// LogSink is a per-session log consumer (implemented by logwriter.Writer).
// Offer must never block.
type LogSink interface {
	Offer(f contracts.Frame) bool
	Close() error
}

// LogFactory creates the log sink for a session when logging becomes active.
// onOverflow is called (non-blocking) when the sink starts dropping frames.
type LogFactory func(sessionID, logKey string, onOverflow func(dropped uint64)) (LogSink, error)

// TXRedactor produces the copy of TX that enters the session ring, i.e. what
// is replayed to newly attaching clients and fanned out live to every
// attachment (implemented by *redact.Redactor). It must keep its own
// per-session state, separate from the log writer's redactor, because both
// consume the same TX bytes. With redaction enabled it returns completed
// lines only (nil while a line is being typed), so keystrokes of a secret
// never reach the ring (doc 10 §7 stage 8).
type TXRedactor interface {
	RedactTX(sessionID string, source contracts.Source, data []byte) []byte
	// ObserveRX arms the password-prompt detector with device output.
	ObserveRX(sessionID string, data []byte)
	// Flush returns the redacted pending partial TX line (on close).
	Flush(sessionID string) (tx, rx []byte)
	Forget(sessionID string)
}

// NetDialer opens SSH/Telnet endpoints (implemented with internal/broker/netterm).
type NetDialer func(ctx context.Context, req contracts.OpenSessionRequest) (backend.Endpoint, error)

// Config configures a Manager.
type Config struct {
	Backend  backend.PortBackend // serial and local shell sessions
	Store    store.Store         // nil: in-memory
	Adapters AdapterResolver     // nil: IdentityResolver
	NetDial  NetDialer           // nil: ssh/telnet unsupported
	Logs     LogFactory          // nil: logging disabled
	Filters  []TXFilter
	// TXView redacts the ring copy of TX (replay and live fan-out). nil:
	// the ring carries raw TX (development/tests only).
	TXView TXRedactor
	// NetLogKey derives the log owner key of an SSH/Telnet session
	// (ADR-015). nil: "<kind>-<sanitized target>".
	NetLogKey func(req contracts.OpenSessionRequest) string
	// OnRX observes upstream output of every session (e.g. the risk
	// filter's display-line tracker). It runs on the session's pump
	// goroutine and must be fast and non-blocking.
	OnRX func(sessionID string, data []byte)
	// OnClosed is called after a session ended (also on broker shutdown),
	// e.g. to drop per-session policy state.
	OnClosed func(sessionID string)

	RingBytes int // per-session ring budget; default 256 KiB
	// RingDir holds ring snapshots of sessions suspended by Shutdown so
	// Restore replays their history (mode 0600 files). "": not persisted.
	RingDir        string
	SubBuffer      int           // per-subscriber channel capacity; default 256
	TXQueue        int           // per-session TX FIFO depth; default 256
	MaxTXBytes     int           // max bytes per TXRequest; default 64 KiB
	MaxSessions    int           // default 64
	MaxAttachments int           // per session; default 32
	LockTTL        time.Duration // default 30s
	SweepInterval  time.Duration // lock expiry + cursor persistence; default 1s
	AuditQueue     int           // bounded audit queue; default 512
	PTY            contracts.PTYOpenRequest

	Now    func() time.Time
	Logger *slog.Logger
}

func (c *Config) defaults() {
	if c.Store == nil {
		c.Store = store.NewMemory()
	}
	if c.Adapters == nil {
		c.Adapters = IdentityResolver{}
	}
	if c.RingBytes <= 0 {
		c.RingBytes = 256 << 10
	}
	if c.SubBuffer <= 0 {
		c.SubBuffer = 256
	}
	if c.TXQueue <= 0 {
		c.TXQueue = 256
	}
	if c.MaxTXBytes <= 0 {
		c.MaxTXBytes = 64 << 10
	}
	if c.MaxSessions <= 0 {
		c.MaxSessions = 64
	}
	if c.MaxAttachments <= 0 {
		c.MaxAttachments = 32
	}
	if c.LockTTL <= 0 {
		c.LockTTL = 30 * time.Second
	}
	if c.SweepInterval <= 0 {
		c.SweepInterval = time.Second
	}
	if c.AuditQueue <= 0 {
		c.AuditQueue = 512
	}
	if c.Now == nil {
		c.Now = contracts.Now
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}
