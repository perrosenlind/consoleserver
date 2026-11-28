package sol

import (
	"context"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// fakeBroker is a minimal single-session sol.Broker for tests.
type fakeBroker struct {
	mu       sync.Mutex
	subs     map[*fakeSub]contracts.Principal
	sent     []contracts.TXRequest
	holder   string
	acquires int
	hbs      int
	releases int
	settings contracts.SerialSettings
	lines    contracts.ModemLines
	applied  []contracts.SerialSettings
	setLines []contracts.ModemLines
	breaks   []time.Duration
	attachEr error
	stateErr error
	applyErr error
	sendErr  error
	hbErr    error
}

func newFake() *fakeBroker {
	return &fakeBroker{subs: map[*fakeSub]contracts.Principal{}, settings: contracts.DefaultSerialSettings()}
}

type fakeSub struct {
	b    *fakeBroker
	ch   chan contracts.Frame
	once sync.Once
}

func (s *fakeSub) Frames() <-chan contracts.Frame { return s.ch }
func (s *fakeSub) Close() error {
	s.once.Do(func() {
		s.b.mu.Lock()
		p := s.b.subs[s]
		delete(s.b.subs, s)
		if s.b.holder == p.ClientID {
			s.b.holder = "" // auto-release on detach
		}
		close(s.ch)
		s.b.mu.Unlock()
	})
	return nil
}

func (b *fakeBroker) emit(f contracts.Frame) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.subs {
		select {
		case s.ch <- f:
		default:
		}
	}
}

func (b *fakeBroker) nsubs() int { b.mu.Lock(); defer b.mu.Unlock(); return len(b.subs) }

func (b *fakeBroker) clients() []contracts.Principal {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []contracts.Principal
	for _, p := range b.subs {
		out = append(out, p)
	}
	return out
}

func (b *fakeBroker) ListSessions(context.Context) ([]contracts.Session, error) { return nil, nil }
func (b *fakeBroker) GetSession(context.Context, string) (contracts.Session, error) {
	return contracts.Session{}, nil
}
func (b *fakeBroker) OpenSession(context.Context, contracts.OpenSessionRequest) (contracts.Session, error) {
	return contracts.Session{ID: "s1"}, nil
}
func (b *fakeBroker) CloseSession(context.Context, string, contracts.Principal) error { return nil }
func (b *fakeBroker) Attach(_ context.Context, _ string, p contracts.Principal, _ uint64, _ bool) (contracts.Subscription, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.attachEr != nil {
		return nil, b.attachEr
	}
	s := &fakeSub{b: b, ch: make(chan contracts.Frame, 64)}
	b.subs[s] = p
	return s, nil
}
func (b *fakeBroker) Send(_ context.Context, _ string, req contracts.TXRequest) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sendErr != nil {
		return b.sendErr
	}
	b.sent = append(b.sent, req)
	return nil
}
func (b *fakeBroker) txBytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []byte
	for _, r := range b.sent {
		out = append(out, r.Data...)
	}
	return out
}
func (b *fakeBroker) Resize(context.Context, string, int, int) error { return nil }
func (b *fakeBroker) SetTXMode(context.Context, string, contracts.TXMode, string, contracts.Principal) error {
	return nil
}
func (b *fakeBroker) AcquireConfigLock(_ context.Context, _ string, p contracts.Principal, ttl time.Duration) (contracts.Lease, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.holder != "" && b.holder != p.ClientID {
		return contracts.Lease{}, contracts.Errf(contracts.ErrLocked, "held by "+b.holder)
	}
	b.holder = p.ClientID
	b.acquires++
	return contracts.Lease{Holder: p.ClientID, TTL: contracts.Duration(ttl)}, nil
}
func (b *fakeBroker) HeartbeatConfigLock(_ context.Context, _ string, p contracts.Principal) (contracts.Lease, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hbs++
	if b.hbErr != nil {
		return contracts.Lease{}, b.hbErr
	}
	if b.holder != p.ClientID {
		return contracts.Lease{}, contracts.Errf(contracts.ErrLocked, "not holder")
	}
	return contracts.Lease{Holder: p.ClientID}, nil
}
func (b *fakeBroker) ReleaseConfigLock(_ context.Context, _ string, p contracts.Principal) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.releases++
	if b.holder == p.ClientID {
		b.holder = ""
	}
	return nil
}
func (b *fakeBroker) ForceReleaseConfigLock(context.Context, string, contracts.Principal) error {
	return nil
}
func (b *fakeBroker) ForceTakeoverConfigLock(context.Context, string, contracts.Principal, time.Duration) (contracts.Lease, error) {
	return contracts.Lease{}, nil
}
func (b *fakeBroker) ApplySettings(_ context.Context, _ string, s contracts.SerialSettings, p contracts.Principal) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.holder != p.ClientID {
		return contracts.Errf(contracts.ErrLocked, "lock required")
	}
	if b.applyErr != nil {
		return b.applyErr
	}
	b.settings = s
	b.applied = append(b.applied, s)
	return nil
}
func (b *fakeBroker) SetLines(_ context.Context, _ string, l contracts.ModemLines, p contracts.Principal) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.holder != p.ClientID {
		return contracts.Errf(contracts.ErrLocked, "lock required")
	}
	if b.applyErr != nil {
		return b.applyErr
	}
	b.lines.DTR, b.lines.RTS = l.DTR, l.RTS
	b.setLines = append(b.setLines, l)
	return nil
}
func (b *fakeBroker) SendBreak(_ context.Context, _ string, d time.Duration, _ contracts.Principal) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.breaks = append(b.breaks, d)
	return nil
}
func (b *fakeBroker) SetLogging(context.Context, string, bool, contracts.Principal) error { return nil }
func (b *fakeBroker) AddBookmark(context.Context, string, string, contracts.Principal) (contracts.Bookmark, error) {
	return contracts.Bookmark{}, nil
}
func (b *fakeBroker) PortState(context.Context, string) (contracts.SerialSettings, contracts.ModemLines, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.settings, b.lines, b.stateErr
}
