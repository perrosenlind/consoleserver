// Package apitest provides an in-memory contracts.Broker for tests of the
// app's API, WebSocket and MCP layers. It models sessions, a bounded ring,
// non-blocking fan-out with gap events, TX modes and config-lock leases.
package apitest

import (
	"context"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// FakeBroker is a thread-safe in-memory broker.
type FakeBroker struct {
	mu       sync.Mutex
	sessions map[string]*fakeSession
	nextID   int

	// RingSize bounds frames retained per session (default 1024).
	RingSize int
	// SubBuffer is the per-subscription channel capacity (default 64).
	SubBuffer int
	// LockTTL is the default lease (default 30s).
	LockTTL time.Duration
	// OnSend, if set, is called (without locks held) after input is
	// accepted; tests use it to emulate device replies via Emit.
	OnSend func(id string, data []byte)
	// Fail, if set, is consulted first by every method; a non-nil error is
	// returned as-is.
	Fail func(method string) error

	callsMu sync.Mutex
	calls   []string
	txs     []contracts.TXRequest
}

type fakeSession struct {
	s            contracts.Session
	portSettings *contracts.SerialSettings // live settings after ApplySettings (port-state only)
	ring         []contracts.Frame
	head         uint64
	subs         map[*fakeSub]struct{}
	log          strings.Builder
}

// NewFakeBroker returns an empty broker.
func NewFakeBroker() *FakeBroker {
	return &FakeBroker{sessions: map[string]*fakeSession{}, RingSize: 1024, SubBuffer: 64, LockTTL: 30 * time.Second}
}

var _ contracts.Broker = (*FakeBroker)(nil)

func (b *FakeBroker) record(m string) error {
	b.callsMu.Lock()
	b.calls = append(b.calls, m)
	b.callsMu.Unlock()
	if b.Fail != nil {
		return b.Fail(m)
	}
	return nil
}

// Calls returns the method names called so far.
func (b *FakeBroker) Calls() []string {
	b.callsMu.Lock()
	defer b.callsMu.Unlock()
	return append([]string(nil), b.calls...)
}

func nf(id string) error {
	return &contracts.Error{Code: contracts.ErrNotFound, Message: "session not found", Details: map[string]any{"id": id}}
}

// AddSession creates a session directly (test setup) and returns its id.
func (b *FakeBroker) AddSession(kind contracts.SessionKind, target string) string {
	s, _ := b.OpenSession(context.Background(), contracts.OpenSessionRequest{Kind: kind, Target: target})
	return s.ID
}

func (b *FakeBroker) get(id string) (*fakeSession, error) {
	fs, ok := b.sessions[id]
	if !ok || fs.s.State == contracts.SessionClosed {
		return nil, nf(id)
	}
	return fs, nil
}

func (b *FakeBroker) snapshot(fs *fakeSession) contracts.Session {
	s := fs.s
	s.Clients = append([]contracts.Attachment(nil), fs.s.Clients...)
	if s.ConfigLock != nil {
		if time.Now().After(s.ConfigLock.ExpiresAt) {
			fs.s.ConfigLock = nil
			s.ConfigLock = nil
		} else {
			l := *s.ConfigLock
			s.ConfigLock = &l
		}
	}
	s.HeadSeq = fs.head
	if s.Lines != nil {
		l := *s.Lines
		s.Lines = &l
	}
	return s
}

func (b *FakeBroker) ListSessions(ctx context.Context) ([]contracts.Session, error) {
	if err := b.record("ListSessions"); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []contracts.Session{}
	for _, fs := range b.sessions {
		if fs.s.State != contracts.SessionClosed {
			out = append(out, b.snapshot(fs))
		}
	}
	return out, nil
}

func (b *FakeBroker) GetSession(ctx context.Context, id string) (contracts.Session, error) {
	if err := b.record("GetSession"); err != nil {
		return contracts.Session{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	fs, err := b.get(id)
	if err != nil {
		return contracts.Session{}, err
	}
	return b.snapshot(fs), nil
}

func (b *FakeBroker) OpenSession(ctx context.Context, req contracts.OpenSessionRequest) (contracts.Session, error) {
	if err := b.record("OpenSession"); err != nil {
		return contracts.Session{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if req.Kind == contracts.KindSerial {
		for _, fs := range b.sessions {
			if fs.s.Kind == req.Kind && fs.s.Target == req.Target && fs.s.State != contracts.SessionClosed {
				return b.snapshot(fs), nil
			}
		}
	}
	b.nextID++
	id := fmt.Sprintf("s%03d", b.nextID)
	fs := &fakeSession{
		s: contracts.Session{ID: id, Kind: req.Kind, Target: req.Target, Title: req.Title, State: contracts.SessionActive,
			TXMode: contracts.TXShared, CreatedAt: contracts.Now(), Cols: req.Cols, Rows: req.Rows, Clients: []contracts.Attachment{}},
		subs: map[*fakeSub]struct{}{},
	}
	b.sessions[id] = fs
	return b.snapshot(fs), nil
}

func (b *FakeBroker) CloseSession(ctx context.Context, id string, p contracts.Principal) error {
	if err := b.record("CloseSession"); err != nil {
		return err
	}
	b.mu.Lock()
	fs, err := b.get(id)
	if err != nil {
		b.mu.Unlock()
		return err
	}
	b.emitLocked(fs, contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvClosed}})
	fs.s.State = contracts.SessionClosed
	subs := fs.subs
	fs.subs = map[*fakeSub]struct{}{}
	b.mu.Unlock()
	for s := range subs {
		s.end()
	}
	return nil
}

// Emit appends a frame (RX by default) to the session ring and fans it out.
func (b *FakeBroker) Emit(id string, f contracts.Frame) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	fs, err := b.get(id)
	if err != nil {
		return err
	}
	if f.Dir == "" {
		f.Dir = contracts.DirRX
	}
	b.emitLocked(fs, f)
	return nil
}

// EmitRX is shorthand for Emit of an RX frame with data.
func (b *FakeBroker) EmitRX(id string, data string) error {
	return b.Emit(id, contracts.Frame{Dir: contracts.DirRX, Data: []byte(data)})
}

func (b *FakeBroker) emitLocked(fs *fakeSession, f contracts.Frame) {
	fs.head++
	f.Seq = fs.head
	if f.TS == 0 {
		f.TS = time.Now().UnixNano()
	}
	fs.ring = append(fs.ring, f)
	if len(fs.ring) > b.RingSize {
		fs.ring = fs.ring[len(fs.ring)-b.RingSize:]
	}
	if f.Dir != contracts.DirEvent {
		fs.log.Write(f.Data)
	}
	for s := range fs.subs {
		s.push(f)
	}
}

type fakeSub struct {
	ch      chan contracts.Frame
	mu      sync.Mutex
	closed  bool
	dropped uint64
	last    uint64
	onClose func()
}

// push never blocks: on a full channel it counts a drop and later emits gap.
func (s *fakeSub) push(f contracts.Frame) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if s.dropped > 0 {
		select {
		case s.ch <- contracts.Frame{Seq: s.last, TS: f.TS, Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvGap, Count: s.dropped}}:
			s.dropped = 0
		default:
			s.dropped++
			s.last = f.Seq
			return
		}
	}
	select {
	case s.ch <- f:
	default:
		s.dropped++
		s.last = f.Seq
	}
}

func (s *fakeSub) end() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
}

func (s *fakeSub) Frames() <-chan contracts.Frame { return s.ch }
func (s *fakeSub) Close() error {
	s.end()
	if s.onClose != nil {
		s.onClose()
	}
	return nil
}

func (b *FakeBroker) Attach(ctx context.Context, id string, p contracts.Principal, fromSeq uint64, interactive bool) (contracts.Subscription, error) {
	if err := b.record("Attach"); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	fs, err := b.get(id)
	if err != nil {
		return nil, err
	}
	sub := &fakeSub{ch: make(chan contracts.Frame, b.SubBuffer)}
	if fromSeq > 0 {
		if len(fs.ring) > 0 && fs.ring[0].Seq > fromSeq+1 {
			sub.push(contracts.Frame{Seq: fs.ring[0].Seq - 1, Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvGap, Count: fs.ring[0].Seq - 1 - fromSeq}})
		}
		for _, f := range fs.ring {
			if f.Seq > fromSeq {
				sub.push(f)
			}
		}
	}
	fs.subs[sub] = struct{}{}
	att := contracts.Attachment{ClientID: p.ClientID, Source: p.Source, Remote: p.Remote, AttachedAt: contracts.Now(), Interactive: interactive}
	fs.s.Clients = append(fs.s.Clients, att)
	sub.onClose = func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		delete(fs.subs, sub)
		for i, c := range fs.s.Clients {
			if c == att {
				fs.s.Clients = append(fs.s.Clients[:i], fs.s.Clients[i+1:]...)
				break
			}
		}
	}
	go func() {
		<-ctx.Done()
		_ = sub.Close()
	}()
	return sub, nil
}

func (b *FakeBroker) Send(ctx context.Context, id string, req contracts.TXRequest) error {
	if err := b.record("Send"); err != nil {
		return err
	}
	b.mu.Lock()
	fs, err := b.get(id)
	if err != nil {
		b.mu.Unlock()
		return err
	}
	switch fs.s.TXMode {
	case contracts.TXReadOnly:
		b.mu.Unlock()
		return contracts.Errf(contracts.ErrTXDenied, "session is read-only")
	case contracts.TXExclusive:
		if fs.s.TXOwner != req.Principal.ClientID {
			b.mu.Unlock()
			return &contracts.Error{Code: contracts.ErrTXDenied, Message: "exclusive TX owned by another client", Details: map[string]any{"owner": fs.s.TXOwner}}
		}
	}
	b.emitLocked(fs, contracts.Frame{Dir: contracts.DirTX, Source: req.Principal.Source, Client: req.Principal.ClientID, Data: append([]byte(nil), req.Data...)})
	b.mu.Unlock()
	b.callsMu.Lock()
	if len(b.txs) >= 1024 {
		b.txs = b.txs[1:]
	}
	b.txs = append(b.txs, req)
	b.callsMu.Unlock()
	if b.OnSend != nil {
		b.OnSend(id, req.Data)
	}
	return nil
}

func (b *FakeBroker) Resize(ctx context.Context, id string, cols, rows int) error {
	if err := b.record("Resize"); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	fs, err := b.get(id)
	if err != nil {
		return err
	}
	fs.s.Cols, fs.s.Rows = cols, rows
	return nil
}

func (b *FakeBroker) SetTXMode(ctx context.Context, id string, mode contracts.TXMode, owner string, p contracts.Principal) error {
	if err := b.record("SetTXMode"); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	fs, err := b.get(id)
	if err != nil {
		return err
	}
	fs.s.TXMode, fs.s.TXOwner = mode, owner
	b.emitLocked(fs, contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvModeChanged, Data: map[string]any{"mode": string(mode), "owner": owner}}})
	return nil
}

func (b *FakeBroker) lease(p contracts.Principal, ttl time.Duration) *contracts.Lease {
	if ttl <= 0 {
		ttl = b.LockTTL
	}
	now := contracts.Now()
	return &contracts.Lease{Holder: p.ClientID, Source: p.Source, AcquiredAt: now, ExpiresAt: now.Add(ttl), TTL: contracts.Duration(ttl)}
}

func (b *FakeBroker) currentLock(fs *fakeSession) *contracts.Lease {
	if fs.s.ConfigLock != nil && time.Now().After(fs.s.ConfigLock.ExpiresAt) {
		fs.s.ConfigLock = nil
	}
	return fs.s.ConfigLock
}

func lockedErr(l *contracts.Lease) error {
	return &contracts.Error{Code: contracts.ErrLocked, Message: "config lock held by " + l.Holder, Details: map[string]any{"holder": l.Holder}}
}

func (b *FakeBroker) lockOp(name, id string, fn func(fs *fakeSession) (contracts.Lease, error)) (contracts.Lease, error) {
	if err := b.record(name); err != nil {
		return contracts.Lease{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	fs, err := b.get(id)
	if err != nil {
		return contracts.Lease{}, err
	}
	l, err := fn(fs)
	if err == nil {
		b.emitLocked(fs, contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvLockChanged, Message: name}})
	}
	return l, err
}

func (b *FakeBroker) AcquireConfigLock(ctx context.Context, id string, p contracts.Principal, ttl time.Duration) (contracts.Lease, error) {
	return b.lockOp("AcquireConfigLock", id, func(fs *fakeSession) (contracts.Lease, error) {
		if l := b.currentLock(fs); l != nil && l.Holder != p.ClientID {
			return contracts.Lease{}, lockedErr(l)
		}
		fs.s.ConfigLock = b.lease(p, ttl)
		return *fs.s.ConfigLock, nil
	})
}

func (b *FakeBroker) HeartbeatConfigLock(ctx context.Context, id string, p contracts.Principal) (contracts.Lease, error) {
	return b.lockOp("HeartbeatConfigLock", id, func(fs *fakeSession) (contracts.Lease, error) {
		l := b.currentLock(fs)
		if l == nil {
			return contracts.Lease{}, contracts.Errf(contracts.ErrConflict, "no config lock held")
		}
		if l.Holder != p.ClientID {
			return contracts.Lease{}, lockedErr(l)
		}
		l.ExpiresAt = contracts.Now().Add(time.Duration(l.TTL))
		return *l, nil
	})
}

func (b *FakeBroker) ReleaseConfigLock(ctx context.Context, id string, p contracts.Principal) error {
	_, err := b.lockOp("ReleaseConfigLock", id, func(fs *fakeSession) (contracts.Lease, error) {
		l := b.currentLock(fs)
		if l == nil {
			return contracts.Lease{}, contracts.Errf(contracts.ErrConflict, "no config lock held")
		}
		if l.Holder != p.ClientID {
			return contracts.Lease{}, lockedErr(l)
		}
		fs.s.ConfigLock = nil
		return contracts.Lease{}, nil
	})
	return err
}

func (b *FakeBroker) ForceReleaseConfigLock(ctx context.Context, id string, p contracts.Principal) error {
	_, err := b.lockOp("ForceReleaseConfigLock", id, func(fs *fakeSession) (contracts.Lease, error) {
		fs.s.ConfigLock = nil
		return contracts.Lease{}, nil
	})
	return err
}

func (b *FakeBroker) ForceTakeoverConfigLock(ctx context.Context, id string, p contracts.Principal, ttl time.Duration) (contracts.Lease, error) {
	return b.lockOp("ForceTakeoverConfigLock", id, func(fs *fakeSession) (contracts.Lease, error) {
		fs.s.ConfigLock = b.lease(p, ttl)
		return *fs.s.ConfigLock, nil
	})
}

func (b *FakeBroker) requireLock(name, id string, p contracts.Principal) (*fakeSession, func(), error) {
	if err := b.record(name); err != nil {
		return nil, nil, err
	}
	b.mu.Lock()
	fs, err := b.get(id)
	if err != nil {
		b.mu.Unlock()
		return nil, nil, err
	}
	l := b.currentLock(fs)
	if l == nil {
		b.mu.Unlock()
		return nil, nil, contracts.Errf(contracts.ErrLocked, "config lock required")
	}
	if l.Holder != p.ClientID {
		b.mu.Unlock()
		return nil, nil, lockedErr(l)
	}
	return fs, b.mu.Unlock, nil
}

func (b *FakeBroker) ApplySettings(ctx context.Context, id string, s contracts.SerialSettings, p contracts.Principal) error {
	fs, unlock, err := b.requireLock("ApplySettings", id, p)
	if err != nil {
		return err
	}
	defer unlock()
	cur := s
	fs.portSettings = &cur
	b.emitLocked(fs, contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvSettings}})
	return nil
}

func (b *FakeBroker) SetLines(ctx context.Context, id string, l contracts.ModemLines, p contracts.Principal) error {
	fs, unlock, err := b.requireLock("SetLines", id, p)
	if err != nil {
		return err
	}
	defer unlock()
	cur := l
	fs.s.Lines = &cur
	b.emitLocked(fs, contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvLines,
		Data: map[string]any{"dtr": l.DTR, "rts": l.RTS}}})
	return nil
}

// TXRequests returns the last (up to 1024) accepted TX requests.
func (b *FakeBroker) TXRequests() []contracts.TXRequest {
	b.callsMu.Lock()
	defer b.callsMu.Unlock()
	return append([]contracts.TXRequest(nil), b.txs...)
}

// PortState reports the session's current settings and modem lines
// (mirrors the broker's optional GET /sessions/{id}/port-state).
func (b *FakeBroker) PortState(ctx context.Context, id string) (contracts.SerialSettings, contracts.ModemLines, error) {
	if err := b.record("PortState"); err != nil {
		return contracts.SerialSettings{}, contracts.ModemLines{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	fs, err := b.get(id)
	if err != nil {
		return contracts.SerialSettings{}, contracts.ModemLines{}, err
	}
	var l contracts.ModemLines
	if fs.s.Lines != nil {
		l = *fs.s.Lines
	}
	st := contracts.DefaultSerialSettings()
	if fs.portSettings != nil {
		st = *fs.portSettings
	}
	return st, l, nil
}

func (b *FakeBroker) SendBreak(ctx context.Context, id string, d time.Duration, p contracts.Principal) error {
	if err := b.record("SendBreak"); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	fs, err := b.get(id)
	if err != nil {
		return err
	}
	b.emitLocked(fs, contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvBreak, Data: map[string]any{"duration": d.String()}}})
	return nil
}

func (b *FakeBroker) SetLogging(ctx context.Context, id string, on bool, p contracts.Principal) error {
	if err := b.record("SetLogging"); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	fs, err := b.get(id)
	if err != nil {
		return err
	}
	fs.s.Logging = on
	return nil
}

func (b *FakeBroker) AddBookmark(ctx context.Context, id string, comment string, p contracts.Principal) (contracts.Bookmark, error) {
	if err := b.record("AddBookmark"); err != nil {
		return contracts.Bookmark{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	fs, err := b.get(id)
	if err != nil {
		return contracts.Bookmark{}, err
	}
	b.emitLocked(fs, contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvBookmark, Message: comment}})
	return contracts.Bookmark{ID: fmt.Sprintf("bm-%s-%d", id, fs.head), SessionID: id, TS: contracts.Now(), Comment: comment, CreatedBy: p.Source}, nil
}

// ExportLog returns the concatenated RX/TX payloads (implements api.LogExporter).
func (b *FakeBroker) ExportLog(ctx context.Context, id string, from, to time.Time, format string) (io.ReadCloser, string, error) {
	if err := b.record("ExportLog"); err != nil {
		return nil, "", err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	fs, ok := b.sessions[id]
	if !ok {
		return nil, "", nf(id)
	}
	return io.NopCloser(strings.NewReader(fs.log.String())), "text/plain; charset=utf-8", nil
}

// Subscribers returns the number of live subscriptions on a session.
func (b *FakeBroker) Subscribers(id string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if fs, ok := b.sessions[id]; ok {
		return len(fs.subs)
	}
	return 0
}
