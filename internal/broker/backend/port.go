package backend

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// PortEndpointOptions configures a PortEndpoint.
type PortEndpointOptions struct {
	// StartSeq is the agent seq to resume after (frames > StartSeq are wanted).
	StartSeq uint64
	// StartEpoch is the agent ring epoch StartSeq belongs to ("" = unknown,
	// e.g. a fresh open or a legacy cursor). When the first stream reports
	// a different epoch the agent restarted: StartSeq is meaningless.
	StartEpoch string
	// Reopen re-opens the port if the agent no longer has it (agent restart).
	// nil disables reopening (e.g. a pty, which cannot survive).
	Reopen func(ctx context.Context) (contracts.PortInfo, error)
	// OnCursor is called with the last agent seq after each frame. It is
	// called on the pump goroutine and must be cheap.
	OnCursor   func(seq uint64)
	MinBackoff time.Duration // default 100ms
	MaxBackoff time.Duration // default 5s
	Settings   contracts.SerialSettings
	Lines      contracts.ModemLines
	Logger     *slog.Logger
}

// PortEndpoint is an agent-backed Endpoint (serial port or pty) that
// reconnects to the agent stream with resume-from-seq.
type PortEndpoint struct {
	be   PortBackend
	key  string
	opts PortEndpointOptions
	log  *slog.Logger

	mu       sync.Mutex
	stream   PortStream
	settings contracts.SerialSettings
	lines    contracts.ModemLines
	last     uint64
	epoch    string // agent ring epoch of last ("" = unknown)
	closed   bool
}

// ReasonAgentRestarted is the EvGap Data["reason"] recorded when the agent
// ring was reset (agent restart); the number of lost frames is unknown.
const ReasonAgentRestarted = "agent_restarted"

// NewPortEndpoint returns an endpoint for the agent port key.
func NewPortEndpoint(be PortBackend, key string, o PortEndpointOptions) *PortEndpoint {
	if o.MinBackoff <= 0 {
		o.MinBackoff = 100 * time.Millisecond
	}
	if o.MaxBackoff <= 0 {
		o.MaxBackoff = 5 * time.Second
	}
	l := o.Logger
	if l == nil {
		l = slog.Default()
	}
	return &PortEndpoint{be: be, key: key, opts: o, log: l.With("port", key), settings: o.Settings, lines: o.Lines, last: o.StartSeq, epoch: o.StartEpoch}
}

// Cursor returns the agent ring epoch and the last agent seq consumed.
func (e *PortEndpoint) Cursor() (epoch string, seq uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.epoch, e.last
}

func agentRestartedGap(msg string) contracts.SessionEvent {
	return contracts.SessionEvent{Type: contracts.EvGap, Message: msg, Data: map[string]any{"reason": ReasonAgentRestarted, "count": "unknown"}}
}

// checkEpoch compares the stream's ring epoch with the cursor's. On a
// change it resets the cursor and reports true: the caller must reopen the
// stream from the new ring's tail, because a stream opened at the old
// cursor may already have skipped seqs of the new ring.
func (e *PortEndpoint) checkEpoch(st PortStream, sink Sink, gapSent *bool) bool {
	ep := StreamEpoch(st)
	if ep == "" {
		return false
	}
	e.mu.Lock()
	prev := e.epoch
	e.epoch = ep
	changed := prev != "" && prev != ep
	if changed {
		e.last = 0
	}
	e.mu.Unlock()
	if !changed {
		return false
	}
	if !*gapSent {
		e.log.Warn("agent ring epoch changed (agent restarted); resuming from the ring tail", "old_epoch", prev, "new_epoch", ep)
		sink.Event(agentRestartedGap("agent restarted; output it buffered before the restart is lost"))
	}
	*gapSent = true
	return true
}

// Key returns the agent port key.
func (e *PortEndpoint) Key() string { return e.key }

// LastSeq returns the last agent seq consumed.
func (e *PortEndpoint) LastSeq() uint64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.last
}

func isPTY(key string) bool { return strings.HasPrefix(key, "pty:") }

func errCode(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

// Run implements Endpoint.
func (e *PortEndpoint) Run(ctx context.Context, sink Sink) error {
	backoff := e.opts.MinBackoff
	agentLost := false // we emitted an agent-unreachable device_gone
	portGone := false
	gapSent := false // an agent_restarted gap was already emitted for this reset
	for {
		if ctx.Err() != nil {
			return nil
		}
		st, err := e.be.Stream(ctx, e.key, e.LastSeq())
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if errCode(err) == contracts.ErrNotFound {
				if e.opts.Reopen == nil {
					return err // pty gone with the agent: terminal
				}
				if info, rerr := e.opts.Reopen(ctx); rerr == nil {
					e.mu.Lock()
					if info.HeadSeq < e.last {
						// The agent ring was reset (agent restart). Resume from
						// the new ring's tail; if the stream reports an epoch,
						// checkEpoch detects this too: emit one gap only.
						e.last = 0
						e.mu.Unlock()
						if !gapSent {
							sink.Event(agentRestartedGap("agent port reopened; output during the outage may be lost"))
						}
						gapSent = true
					} else {
						e.mu.Unlock()
					}
					continue
				}
			}
			if !agentLost {
				agentLost = true
				e.log.Warn("agent stream unavailable", "err", err)
				sink.Event(contracts.SessionEvent{Type: contracts.EvDeviceGone, Message: "agent connection lost", Data: map[string]any{"reason": "agent_unreachable"}})
				sink.State(contracts.SessionDegraded)
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > e.opts.MaxBackoff {
				backoff = e.opts.MaxBackoff
			}
			continue
		}
		backoff = e.opts.MinBackoff
		if e.checkEpoch(st, sink, &gapSent) {
			st.Close()
			continue // reconnect from the new ring's tail (cursor reset to 0)
		}
		gapSent = false
		e.mu.Lock()
		if e.closed {
			e.mu.Unlock()
			st.Close()
			return nil
		}
		e.stream = st
		e.mu.Unlock()
		if agentLost {
			agentLost = false
			sink.Event(contracts.SessionEvent{Type: contracts.EvDeviceBack, Message: "agent connection restored", Data: map[string]any{"reason": "agent_reconnected"}})
		}
		if !portGone {
			sink.State(contracts.SessionActive)
		}
		err = e.pump(ctx, st, sink, &portGone)
		e.mu.Lock()
		if e.stream == st {
			e.stream = nil
		}
		e.mu.Unlock()
		st.Close()
		if ctx.Err() != nil {
			return nil
		}
		e.log.Info("agent stream ended; reconnecting", "err", err, "last_seq", e.LastSeq())
	}
}

func (e *PortEndpoint) pump(ctx context.Context, st PortStream, sink Sink, portGone *bool) error {
	for {
		f, err := st.Recv(ctx)
		if err != nil {
			return err
		}
		e.mu.Lock()
		dup := f.Seq != 0 && f.Seq <= e.last
		if !dup && f.Seq > e.last {
			e.last = f.Seq
		}
		last := e.last
		e.mu.Unlock()
		if dup {
			continue
		}
		switch f.Type {
		case contracts.AgentFrameRX:
			sink.RX(f.TS, f.Data)
		case contracts.AgentFrameGap:
			sink.Event(contracts.SessionEvent{Type: contracts.EvGap, Count: f.Lost, Message: "agent ring overrun", Data: map[string]any{"reason": "agent_gap"}})
		case contracts.AgentFramePortGone:
			*portGone = true
			sink.Event(contracts.SessionEvent{Type: contracts.EvDeviceGone, Message: "adapter disconnected"})
			sink.State(contracts.SessionDegraded)
		case contracts.AgentFramePortBack:
			*portGone = false
			sink.Event(contracts.SessionEvent{Type: contracts.EvDeviceBack, Message: "adapter reconnected"})
			sink.State(contracts.SessionActive)
		case contracts.AgentFrameTXEcho: // the broker echoes TX itself with source attribution
		}
		if e.opts.OnCursor != nil {
			e.opts.OnCursor(last)
		}
	}
}

// Write sends TX bytes on the current agent stream.
func (e *PortEndpoint) Write(ctx context.Context, p []byte) error {
	e.mu.Lock()
	st := e.stream
	e.mu.Unlock()
	if st == nil {
		return Unavailable("agent stream not connected")
	}
	if err := st.Send(ctx, p); err != nil {
		return Unavailable("agent write failed: " + err.Error())
	}
	return nil
}

// Resize resizes a pty; it is a no-op for serial ports.
func (e *PortEndpoint) Resize(ctx context.Context, cols, rows int) error {
	if !isPTY(e.key) {
		return nil
	}
	return e.be.ResizePTY(ctx, e.key, cols, rows)
}

// Close closes the stream and the agent port.
func (e *PortEndpoint) Close(ctx context.Context) error {
	e.mu.Lock()
	e.closed = true
	st := e.stream
	e.stream = nil
	e.mu.Unlock()
	if st != nil {
		st.Close()
	}
	return e.be.ClosePort(ctx, e.key)
}

// ApplySettings implements Controller.
func (e *PortEndpoint) ApplySettings(ctx context.Context, s contracts.SerialSettings) error {
	if isPTY(e.key) {
		return Unsupported("serial settings")
	}
	if err := e.be.ApplySettings(ctx, e.key, s); err != nil {
		return err
	}
	e.mu.Lock()
	e.settings = s
	e.mu.Unlock()
	return nil
}

// SetLines implements Controller.
func (e *PortEndpoint) SetLines(ctx context.Context, l contracts.ModemLines) error {
	if isPTY(e.key) {
		return Unsupported("modem lines")
	}
	if err := e.be.SetLines(ctx, e.key, l); err != nil {
		return err
	}
	e.mu.Lock()
	e.lines.DTR, e.lines.RTS = l.DTR, l.RTS
	e.mu.Unlock()
	return nil
}

// Settings implements Controller.
func (e *PortEndpoint) Settings() (contracts.SerialSettings, contracts.ModemLines) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.settings, e.lines
}

// SendBreak implements Breaker.
func (e *PortEndpoint) SendBreak(ctx context.Context, d time.Duration) error {
	if isPTY(e.key) {
		return Unsupported("break")
	}
	return e.be.SendBreak(ctx, e.key, d)
}
