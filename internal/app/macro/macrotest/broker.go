// Package macrotest provides a scripted fake contracts.Broker for tests of
// macros and workflows.
package macrotest

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Rule scripts a response to TX containing Match.
type Rule struct {
	Match string   // substring of the sent data ("" matches anything)
	Reply []string // RX chunks emitted after the send (in order)
	Err   error    // error returned from Send instead of replying
	Once  bool     // rule is removed after first use
}

// Sent records one Send call.
type Sent struct {
	SessionID string
	Data      string
	Principal contracts.Principal
}

// Broker is a scripted, in-memory fake. Unscripted methods return zero values.
type Broker struct {
	mu        sync.Mutex
	rules     map[string][]Rule // per session id
	subs      map[string][]*Sub
	sent      []Sent
	attaches  []contracts.Principal
	AttachErr error
	// OnSend, if set, is called (without the lock held) after each Send is
	// recorded; returning a non-nil error makes Send fail.
	OnSend func(sessionID, data string) error
	seq    uint64
}

// New returns an empty fake broker.
func New() *Broker {
	return &Broker{rules: map[string][]Rule{}, subs: map[string][]*Sub{}}
}

// On adds a rule for session id.
func (b *Broker) On(sessionID string, r Rule) *Broker {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rules[sessionID] = append(b.rules[sessionID], r)
	return b
}

// Sent returns a copy of all sends.
func (b *Broker) Sent() []Sent {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]Sent(nil), b.sent...)
}

// SentData returns the data of all sends to sessionID.
func (b *Broker) SentData(sessionID string) []string {
	var out []string
	for _, s := range b.Sent() {
		if s.SessionID == sessionID {
			out = append(out, s.Data)
		}
	}
	return out
}

// Attaches returns the principals of all Attach calls.
func (b *Broker) Attaches() []contracts.Principal {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]contracts.Principal(nil), b.attaches...)
}

// Subscribers returns the number of open subscriptions on sessionID.
func (b *Broker) Subscribers(sessionID string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs[sessionID])
}

// Emit pushes RX chunks to all subscribers of sessionID.
func (b *Broker) Emit(sessionID string, chunks ...string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, c := range chunks {
		b.emitLocked(sessionID, contracts.Frame{Dir: contracts.DirRX, Data: []byte(c)})
	}
}

// EmitEvent pushes an in-band event to all subscribers of sessionID.
func (b *Broker) EmitEvent(sessionID string, ev contracts.SessionEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.emitLocked(sessionID, contracts.Frame{Dir: contracts.DirEvent, Event: &ev})
}

// CloseSubs closes the frame channels of all subscribers of sessionID.
func (b *Broker) CloseSubs(sessionID string) {
	b.mu.Lock()
	subs := b.subs[sessionID]
	b.mu.Unlock()
	for _, s := range subs {
		_ = s.Close()
	}
}

func (b *Broker) emitLocked(sessionID string, f contracts.Frame) {
	b.seq++
	f.Seq = b.seq
	f.TS = time.Now().UnixNano()
	for _, s := range b.subs[sessionID] {
		s.push(f)
	}
}

// Sub is a fake subscription with a bounded channel; overflow drops frames
// and later delivers an EvGap (mirroring broker semantics).
type Sub struct {
	b      *Broker
	sid    string
	ch     chan contracts.Frame
	mu     sync.Mutex
	closed bool
	lost   uint64
}

func (s *Sub) Frames() <-chan contracts.Frame { return s.ch }

func (s *Sub) push(f contracts.Frame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if s.lost > 0 {
		select {
		case s.ch <- contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvGap, Count: s.lost}}:
			s.lost = 0
		default:
			s.lost++
			return
		}
	}
	select {
	case s.ch <- f:
	default:
		s.lost++
	}
}

func (s *Sub) Close() error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
	s.mu.Unlock()
	s.b.mu.Lock()
	defer s.b.mu.Unlock()
	subs := s.b.subs[s.sid]
	for i, x := range subs {
		if x == s {
			s.b.subs[s.sid] = append(subs[:i], subs[i+1:]...)
			break
		}
	}
	return nil
}

func (b *Broker) Attach(ctx context.Context, id string, p contracts.Principal, fromSeq uint64, interactive bool) (contracts.Subscription, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.attaches = append(b.attaches, p)
	if b.AttachErr != nil {
		return nil, b.AttachErr
	}
	s := &Sub{b: b, sid: id, ch: make(chan contracts.Frame, 256)}
	b.subs[id] = append(b.subs[id], s)
	return s, nil
}

func (b *Broker) Send(ctx context.Context, id string, req contracts.TXRequest) error {
	data := string(req.Data)
	b.mu.Lock()
	b.sent = append(b.sent, Sent{SessionID: id, Data: data, Principal: req.Principal})
	hook := b.OnSend
	b.mu.Unlock()
	if hook != nil {
		if err := hook(id, data); err != nil {
			return err
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rules := b.rules[id]
	for i, r := range rules {
		if r.Match != "" && !strings.Contains(data, r.Match) {
			continue
		}
		if r.Once {
			b.rules[id] = append(rules[:i:i], rules[i+1:]...)
		}
		if r.Err != nil {
			return r.Err
		}
		for _, c := range r.Reply {
			b.emitLocked(id, contracts.Frame{Dir: contracts.DirRX, Data: []byte(c)})
		}
		return nil
	}
	return nil
}

func (b *Broker) ListSessions(ctx context.Context) ([]contracts.Session, error) { return nil, nil }
func (b *Broker) GetSession(ctx context.Context, id string) (contracts.Session, error) {
	return contracts.Session{ID: id, State: contracts.SessionActive}, nil
}
func (b *Broker) OpenSession(ctx context.Context, req contracts.OpenSessionRequest) (contracts.Session, error) {
	return contracts.Session{ID: req.Target, Kind: req.Kind, Target: req.Target, State: contracts.SessionActive}, nil
}
func (b *Broker) CloseSession(ctx context.Context, id string, p contracts.Principal) error {
	return nil
}
func (b *Broker) Resize(ctx context.Context, id string, cols, rows int) error { return nil }
func (b *Broker) SetTXMode(ctx context.Context, id string, mode contracts.TXMode, owner string, p contracts.Principal) error {
	return nil
}
func (b *Broker) AcquireConfigLock(ctx context.Context, id string, p contracts.Principal, ttl time.Duration) (contracts.Lease, error) {
	return contracts.Lease{Holder: p.ClientID, Source: p.Source}, nil
}
func (b *Broker) HeartbeatConfigLock(ctx context.Context, id string, p contracts.Principal) (contracts.Lease, error) {
	return contracts.Lease{Holder: p.ClientID, Source: p.Source}, nil
}
func (b *Broker) ReleaseConfigLock(ctx context.Context, id string, p contracts.Principal) error {
	return nil
}
func (b *Broker) ForceReleaseConfigLock(ctx context.Context, id string, p contracts.Principal) error {
	return nil
}
func (b *Broker) ForceTakeoverConfigLock(ctx context.Context, id string, p contracts.Principal, ttl time.Duration) (contracts.Lease, error) {
	return contracts.Lease{Holder: p.ClientID, Source: p.Source}, nil
}
func (b *Broker) ApplySettings(ctx context.Context, id string, s contracts.SerialSettings, p contracts.Principal) error {
	return nil
}
func (b *Broker) SetLines(ctx context.Context, id string, l contracts.ModemLines, p contracts.Principal) error {
	return nil
}
func (b *Broker) SendBreak(ctx context.Context, id string, d time.Duration, p contracts.Principal) error {
	return nil
}
func (b *Broker) SetLogging(ctx context.Context, id string, on bool, p contracts.Principal) error {
	return nil
}
func (b *Broker) AddBookmark(ctx context.Context, id string, comment string, p contracts.Principal) (contracts.Bookmark, error) {
	return contracts.Bookmark{SessionID: id, Comment: comment, CreatedBy: p.Source}, nil
}

var _ contracts.Broker = (*Broker)(nil)
