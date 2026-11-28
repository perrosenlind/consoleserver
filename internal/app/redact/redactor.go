package redact

import (
	"sync"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// RXMode selects how RedactRX treats the logged copy of equipment output.
type RXMode uint8

const (
	// RXOff logs RX unchanged (default; §21 scopes redaction to input).
	RXOff RXMode = iota
	// RXFrame redacts each RX frame independently (no added latency; secrets
	// split across frames are missed).
	RXFrame
	// RXLine assembles RX into lines before redacting (catches echoed
	// secrets; log timing becomes per line, call Flush on idle).
	RXLine
)

// DefaultMaxSessions bounds per-session state held by a Redactor.
const DefaultMaxSessions = 1024

// Config configures a Redactor.
type Config struct {
	Rules *RuleSet // nil = MustCompile(nil, Options{})
	// Disabled turns redaction off: RedactTX returns data unchanged at
	// keystroke granularity.
	Disabled bool
	RXMode   RXMode
	MaxLine  int // per-session line buffer bound; <=0 DefaultMaxLine
	// MaxSessions bounds tracked sessions; the least recently used session
	// state is dropped (its partial line is lost from the log) beyond it.
	MaxSessions int
	// Resolve maps a session id to the scope target for vendor/profile
	// rules. nil = global rules only. Called once per session state.
	Resolve func(sessionID string) Target
}

type sessState struct {
	mu      sync.Mutex
	tx      *Stream
	rx      *RXStream
	touched uint64
}

// Redactor is the broker-facing redaction hook: it produces the logged copy
// of TX (and optionally RX) per session. Safe for concurrent use.
type Redactor struct {
	cfg Config

	mu       sync.Mutex
	rs       *RuleSet
	sessions map[string]*sessState
	clock    uint64
}

// NewRedactor returns a Redactor.
func NewRedactor(cfg Config) *Redactor {
	if cfg.Rules == nil {
		cfg.Rules = MustCompile(nil, Options{})
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = DefaultMaxSessions
	}
	if cfg.MaxLine <= 0 {
		cfg.MaxLine = DefaultMaxLine
	}
	return &Redactor{cfg: cfg, rs: cfg.Rules, sessions: make(map[string]*sessState)}
}

// SetRules swaps the rule set for all sessions (pending partial lines are
// kept and redacted with the new rules).
func (r *Redactor) SetRules(rs *RuleSet) {
	if rs == nil {
		return
	}
	r.mu.Lock()
	r.rs = rs
	states := make([]*sessState, 0, len(r.sessions))
	for _, s := range r.sessions {
		states = append(states, s)
	}
	r.mu.Unlock()
	for _, s := range states {
		s.mu.Lock()
		s.tx.rs = rs
		s.rx.rs = rs
		s.mu.Unlock()
	}
}

// Rules returns the current rule set.
func (r *Redactor) Rules() *RuleSet {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rs
}

func (r *Redactor) state(sessionID string) *sessState {
	r.mu.Lock()
	r.clock++
	if s, ok := r.sessions[sessionID]; ok {
		s.touched = r.clock
		r.mu.Unlock()
		return s
	}
	r.mu.Unlock()
	// Resolve outside the global lock: a slow resolver must not stall other
	// sessions' RX/TX logging.
	var t Target
	if r.cfg.Resolve != nil {
		t = r.cfg.Resolve(sessionID)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.clock++
	if s, ok := r.sessions[sessionID]; ok { // created concurrently
		s.touched = r.clock
		return s
	}
	if len(r.sessions) >= r.cfg.MaxSessions {
		var oldID string
		var old uint64 = ^uint64(0)
		for id, s := range r.sessions {
			if s.touched < old {
				old, oldID = s.touched, id
			}
		}
		delete(r.sessions, oldID)
	}
	s := &sessState{
		tx:      NewStream(r.rs, t, r.cfg.MaxLine),
		rx:      NewRXStream(r.rs, t, r.cfg.MaxLine),
		touched: r.clock,
	}
	r.sessions[sessionID] = s
	return s
}

// RedactTX returns the logged copy of TX data for a session. With redaction
// enabled it returns only completed lines (nil while a line is being typed),
// for every source, because the device has one input line per session.
func (r *Redactor) RedactTX(sessionID string, source contracts.Source, data []byte) []byte {
	_ = source // all sources share the device's single line buffer
	if r.cfg.Disabled {
		return data
	}
	s := r.state(sessionID)
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tx.Write(data)
}

// ObserveRX feeds equipment output for password-prompt awareness. It never
// blocks on anything but the session's own lock and copies at most a small
// bounded tail.
func (r *Redactor) ObserveRX(sessionID string, data []byte) {
	if r.cfg.Disabled || len(data) == 0 {
		return
	}
	s := r.state(sessionID)
	s.mu.Lock()
	s.tx.ObserveRX(data)
	s.mu.Unlock()
}

// RedactRX returns the logged copy of RX data according to Config.RXMode.
func (r *Redactor) RedactRX(sessionID string, data []byte) []byte {
	if r.cfg.Disabled || r.cfg.RXMode == RXOff {
		return data
	}
	s := r.state(sessionID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.cfg.RXMode == RXFrame {
		return s.rx.rs.Redact(data, s.rx.t)
	}
	return s.rx.Write(data)
}

// Flush returns the redacted partial TX line and (in RXLine mode) partial
// RX line of a session, e.g. on idle timeout or before close.
func (r *Redactor) Flush(sessionID string) (tx, rx []byte) {
	r.mu.Lock()
	s, ok := r.sessions[sessionID]
	r.mu.Unlock()
	if !ok {
		return nil, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tx.Flush(), s.rx.Flush()
}

// Forget drops a session's state (call on session close after Flush).
func (r *Redactor) Forget(sessionID string) {
	r.mu.Lock()
	delete(r.sessions, sessionID)
	r.mu.Unlock()
}

// Sessions returns the number of tracked sessions.
func (r *Redactor) Sessions() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.sessions)
}

// RedactText redacts a whole text (exports, diagnostics) for a target.
func (r *Redactor) RedactText(data []byte, t Target) []byte {
	if r.cfg.Disabled {
		return data
	}
	return r.Rules().Redact(data, t)
}
