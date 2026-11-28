package contracts

import (
	"context"
	"time"
)

type SessionKind string

const (
	KindSerial SessionKind = "serial"
	KindSSH    SessionKind = "ssh"
	KindTelnet SessionKind = "telnet"
	KindShell  SessionKind = "shell"
)

// TXMode controls which attached clients may write (§9).
type TXMode string

const (
	TXShared    TXMode = "shared"
	TXExclusive TXMode = "exclusive"
	TXReadOnly  TXMode = "readonly"
)

type SessionState string

const (
	SessionStarting SessionState = "starting"
	SessionActive   SessionState = "active"
	SessionDegraded SessionState = "degraded" // e.g. adapter unplugged; session waits for reconnect
	SessionClosed   SessionState = "closed"
)

// Session is a broker-owned terminal session (§8).
type Session struct {
	ID      string       `json:"id"`
	Kind    SessionKind  `json:"kind"`
	Target  string       `json:"target"` // adapter id, ssh/telnet profile id, or "local"
	Title   string       `json:"title"`
	State   SessionState `json:"state"`
	TXMode  TXMode       `json:"tx_mode"`
	TXOwner string       `json:"tx_owner,omitempty"` // client id when exclusive
	Logging bool         `json:"logging"`
	// LoggingMode is the per-session logging setting: auto (default; on
	// while an interactive client is attached), on, or off (explicit).
	LoggingMode LoggingMode `json:"logging_mode,omitempty"`
	// LoggingReason explains the effective state: explicit | interactive
	// | background | off.
	LoggingReason string       `json:"logging_reason,omitempty"`
	Clients       []Attachment `json:"clients"`
	ConfigLock    *Lease       `json:"config_lock,omitempty"`
	CreatedAt     time.Time    `json:"created_at"`
	Cols          int          `json:"cols,omitempty"`
	Rows          int          `json:"rows,omitempty"`
	HeadSeq       uint64       `json:"head_seq,omitempty"` // newest seq in the session ring (resume cursor)
	LogKey        string       `json:"log_key,omitempty"`  // log owner directory under logs/ (ADR-015)
	// Lines is the current DTR/RTS (and read-only input) state of a serial
	// session when known; nil for non-serial sessions or unknown state.
	Lines *ModemLines `json:"lines,omitempty"`
	// Settings is the live serial configuration of a serial session when
	// known (may differ from the adapter's stored defaults after Apply).
	Settings *SerialSettings `json:"settings,omitempty"`
}

type Attachment struct {
	ClientID    string    `json:"client_id"`
	Source      Source    `json:"source"`
	Remote      string    `json:"remote,omitempty"`
	AttachedAt  time.Time `json:"attached_at"`
	Interactive bool      `json:"interactive"`
}

// Lease is a configuration lock (§10, ADR-003).
type Lease struct {
	Holder     string    `json:"holder"` // client id
	Source     Source    `json:"source"`
	AcquiredAt time.Time `json:"acquired_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	TTL        Duration  `json:"ttl"`
}

// Direction of a frame in a session stream.
type Direction string

const (
	DirRX    Direction = "rx"    // from equipment
	DirTX    Direction = "tx"    // to equipment
	DirEvent Direction = "event" // in-band session event (gap, lock change, mode change, bookmark ...)
)

// Frame is the unit of session data in rings, logs and streams (ADR-002).
// Seq is monotonic per session (broker) or per port (agent).
type Frame struct {
	Seq    uint64        `json:"seq"`
	TS     int64         `json:"ts"` // unix nanoseconds UTC
	Dir    Direction     `json:"dir"`
	Source Source        `json:"source,omitempty"` // TX only
	Client string        `json:"client,omitempty"` // TX only
	Data   []byte        `json:"data,omitempty"`   // base64 in JSON
	Event  *SessionEvent `json:"event,omitempty"`
}

type SessionEventType string

const (
	EvGap         SessionEventType = "gap" // consumer missed frames; Count = frames lost
	EvLogOverflow SessionEventType = "log_overflow"
	EvModeChanged SessionEventType = "tx_mode_changed"
	EvLockChanged SessionEventType = "lock_changed"
	EvSettings    SessionEventType = "settings_changed"
	EvBreak       SessionEventType = "break"
	EvLines       SessionEventType = "lines_changed"
	EvAttach      SessionEventType = "attach"
	EvDetach      SessionEventType = "detach"
	EvDeviceGone  SessionEventType = "device_gone"
	EvDeviceBack  SessionEventType = "device_back"
	EvBookmark    SessionEventType = "bookmark"
	EvClosed      SessionEventType = "closed"
	// EvLoggingChanged reports a change of the effective logging state
	// (Data: logging bool, reason, mode).
	EvLoggingChanged SessionEventType = "logging_changed"
	// EvLogin reports scripted-login progress of a network session
	// (Data["stage"]: username_sent, password_sent, failed, timeout). It
	// never carries credential values.
	EvLogin SessionEventType = "login"
)

// LoggingMode is a session's logging setting.
type LoggingMode string

const (
	LoggingAuto LoggingMode = "auto"
	LoggingOn   LoggingMode = "on"
	LoggingOff  LoggingMode = "off"
)

// Logging reasons (Session.LoggingReason).
const (
	LogReasonExplicit    = "explicit"
	LogReasonInteractive = "interactive"
	LogReasonBackground  = "background"
	LogReasonOff         = "off"
)

type SessionEvent struct {
	Type    SessionEventType `json:"type"`
	Count   uint64           `json:"count,omitempty"`
	Message string           `json:"message,omitempty"`
	Data    map[string]any   `json:"data,omitempty"`
}

// Bookmark annotates a point in session history (§18).
type Bookmark struct {
	ID        string    `json:"id"`
	SessionID string    `json:"session_id"`
	AdapterID string    `json:"adapter_id,omitempty"`
	TS        time.Time `json:"ts"`
	Comment   string    `json:"comment,omitempty"`
	CreatedBy Source    `json:"created_by"`
}

// TXRequest is input sent to a session from any source.
type TXRequest struct {
	Data      []byte    `json:"data"`
	Principal Principal `json:"principal"`
	// Broadcast id groups the same input sent to several sessions (§15).
	BroadcastID string `json:"broadcast_id,omitempty"`
}

// Broker is the session broker service contract used by app services
// (API, MCP, macros, workflows). Implementations: in-process or mTLS client.
type Broker interface {
	ListSessions(ctx context.Context) ([]Session, error)
	GetSession(ctx context.Context, id string) (Session, error)
	OpenSession(ctx context.Context, req OpenSessionRequest) (Session, error)
	CloseSession(ctx context.Context, id string, p Principal) error

	// Attach returns a subscription delivering frames starting after fromSeq
	// (0 = live tail; SeqFromTail = everything retained in the ring, then
	// live; stored history comes from the session log). Never blocks the session:
	// a slow subscriber receives an EvGap frame.
	Attach(ctx context.Context, id string, p Principal, fromSeq uint64, interactive bool) (Subscription, error)
	Send(ctx context.Context, id string, req TXRequest) error
	Resize(ctx context.Context, id string, cols, rows int) error

	SetTXMode(ctx context.Context, id string, mode TXMode, owner string, p Principal) error

	AcquireConfigLock(ctx context.Context, id string, p Principal, ttl time.Duration) (Lease, error)
	HeartbeatConfigLock(ctx context.Context, id string, p Principal) (Lease, error)
	ReleaseConfigLock(ctx context.Context, id string, p Principal) error
	ForceReleaseConfigLock(ctx context.Context, id string, p Principal) error
	ForceTakeoverConfigLock(ctx context.Context, id string, p Principal, ttl time.Duration) (Lease, error)

	// Physical controls; require the caller to hold the config lock.
	ApplySettings(ctx context.Context, id string, s SerialSettings, p Principal) error
	SetLines(ctx context.Context, id string, l ModemLines, p Principal) error
	SendBreak(ctx context.Context, id string, d time.Duration, p Principal) error // BREAK does not require lock

	SetLogging(ctx context.Context, id string, on bool, p Principal) error
	AddBookmark(ctx context.Context, id string, comment string, p Principal) (Bookmark, error)
}

type OpenSessionRequest struct {
	Kind      SessionKind `json:"kind"`
	Target    string      `json:"target"`
	Title     string      `json:"title,omitempty"`
	Cols      int         `json:"cols,omitempty"`
	Rows      int         `json:"rows,omitempty"`
	Principal Principal   `json:"principal"`
	// Connection (ssh/telnet) overrides the stored profile / target string.
	Connection *ConnectionTarget `json:"connection,omitempty"`
	// Credentials (ssh/telnet) are ephemeral: held in broker memory only,
	// never persisted, logged or echoed (ADR-011).
	Credentials *SessionCredentials `json:"credentials,omitempty"`
	// For serial, an existing session on the same adapter is returned instead of
	// opening a second one: one session per physical port.
}

type Subscription interface {
	Frames() <-chan Frame
	Close() error
}

// Duration marshals as a Go duration string ("30s").
type Duration time.Duration

func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}
