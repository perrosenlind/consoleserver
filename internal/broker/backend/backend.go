// Package backend defines the broker's upstream abstractions:
//
//   - PortBackend: the narrow view of the host agent API the broker needs
//     (implemented over HTTPS/WebSocket by backend/agentclient and in memory
//     by backend/fake).
//   - Endpoint: what a session pumps data from/to, regardless of kind. Serial
//     and local-shell sessions use PortEndpoint (agent-backed with
//     resume-from-seq); SSH and Telnet sessions use internal/broker/netterm.
package backend

import (
	"context"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// PortBackend is the subset of the host agent API used by the broker.
// Errors should be *contracts.Error where the agent returned one.
type PortBackend interface {
	ListPorts(ctx context.Context) ([]contracts.PortInfo, error)
	OpenPort(ctx context.Context, key string, req contracts.PortOpenRequest) (contracts.PortInfo, error)
	ClosePort(ctx context.Context, key string) error
	// OpenPTY starts a local shell; the returned PortInfo.Key is "pty:<id>"
	// and is used with Stream/ClosePort like a serial port.
	OpenPTY(ctx context.Context, req contracts.PTYOpenRequest) (contracts.PortInfo, error)
	ResizePTY(ctx context.Context, key string, cols, rows int) error
	// Stream opens the port stream delivering frames with seq > fromSeq
	// (implementations must tolerate an agent that re-sends fromSeq itself).
	Stream(ctx context.Context, key string, fromSeq uint64) (PortStream, error)
	ApplySettings(ctx context.Context, key string, s contracts.SerialSettings) error
	SetLines(ctx context.Context, key string, l contracts.ModemLines) error
	SendBreak(ctx context.Context, key string, d time.Duration) error
}

// PortStream is one agent stream connection. Send writes TX bytes, which the
// agent applies in arrival order. Recv and Send may be used concurrently.
type PortStream interface {
	Recv(ctx context.Context) (wire.AgentFrame, error)
	Send(ctx context.Context, data []byte) error
	Close() error
}

// EpochStream is optionally implemented by a PortStream that knows the
// agent ring epoch (the agent's X-CSD-Ring-Epoch stream header): a random id
// per agent ring instance. A different epoch than the one a cursor was taken
// in means the agent restarted and its seqs were reset.
type EpochStream interface {
	Epoch() string
}

// StreamEpoch returns the stream's ring epoch, or "" when unknown.
func StreamEpoch(st PortStream) string {
	if e, ok := st.(EpochStream); ok {
		return e.Epoch()
	}
	return ""
}

// Sink receives upstream output for a session. Implementations must not block
// for long (the session appends into its ring).
type Sink interface {
	RX(ts int64, data []byte)
	Event(ev contracts.SessionEvent)
	State(s contracts.SessionState)
}

// Endpoint is the upstream side of a session.
type Endpoint interface {
	// Run pumps output into sink until ctx is cancelled (returns nil) or the
	// endpoint terminates for good (returns the cause, or nil for a clean
	// remote close). Run is called once.
	Run(ctx context.Context, sink Sink) error
	Write(ctx context.Context, p []byte) error
	Resize(ctx context.Context, cols, rows int) error
	// Close releases upstream resources (closes the agent port, SSH conn ...).
	Close(ctx context.Context) error
}

// Controller is implemented by endpoints with physical line settings.
type Controller interface {
	ApplySettings(ctx context.Context, s contracts.SerialSettings) error
	SetLines(ctx context.Context, l contracts.ModemLines) error
	Settings() (contracts.SerialSettings, contracts.ModemLines)
}

// Breaker is implemented by endpoints that can send a BREAK.
type Breaker interface {
	SendBreak(ctx context.Context, d time.Duration) error
}

// Unsupported returns the error used for operations an endpoint cannot do.
func Unsupported(op string) error {
	return contracts.Errf(contracts.ErrInvalid, op+" is not supported by this session kind")
}

// Unavailable wraps a transient upstream failure.
func Unavailable(msg string) error { return contracts.Errf(contracts.ErrUnavailable, msg) }
