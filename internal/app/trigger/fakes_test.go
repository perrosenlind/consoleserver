package trigger

import (
	"context"
	"errors"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// fakeClock is a manually advanced clock.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	at      time.Time
	f       func()
	stopped bool
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) AfterFunc(d time.Duration, f func()) func() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		was := !t.stopped
		t.stopped = true
		return was
	}
}

// Advance moves time forward and runs due timers synchronously.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []*fakeTimer
	var rest []*fakeTimer
	for _, t := range c.timers {
		if !t.stopped && !t.at.After(c.now) {
			t.stopped = true
			due = append(due, t)
		} else if !t.stopped {
			rest = append(rest, t)
		}
	}
	c.timers = rest
	c.mu.Unlock()
	sort.Slice(due, func(i, j int) bool { return due[i].at.Before(due[j].at) })
	for _, t := range due {
		t.f()
	}
}

func (c *fakeClock) pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.timers)
}

type fakeSub struct {
	ch     chan contracts.Frame
	once   sync.Once
	closed chan struct{}
}

func newFakeSub() *fakeSub {
	return &fakeSub{ch: make(chan contracts.Frame, 64), closed: make(chan struct{})}
}
func (s *fakeSub) Frames() <-chan contracts.Frame { return s.ch }
func (s *fakeSub) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

// fakeBroker implements SessionBroker, Bookmarker and LoggingControl.
type fakeBroker struct {
	mu        sync.Mutex
	sessions  []contracts.Session
	subs      map[string]*fakeSub
	attachErr error
	listErr   error
	attaches  []contracts.Principal
	bookmarks []string
	logging   map[string]bool
	logCalls  []bool
	bmErr     error
}

func newFakeBroker(sessions ...contracts.Session) *fakeBroker {
	return &fakeBroker{sessions: sessions, subs: map[string]*fakeSub{}, logging: map[string]bool{}}
}

func (b *fakeBroker) ListSessions(context.Context) ([]contracts.Session, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.listErr != nil {
		return nil, b.listErr
	}
	return append([]contracts.Session(nil), b.sessions...), nil
}

func (b *fakeBroker) Attach(_ context.Context, id string, p contracts.Principal, _ uint64, interactive bool) (contracts.Subscription, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.attachErr != nil {
		return nil, b.attachErr
	}
	if interactive {
		return nil, errors.New("trigger must attach non-interactive")
	}
	b.attaches = append(b.attaches, p)
	s := newFakeSub()
	b.subs[id] = s
	return s, nil
}

func (b *fakeBroker) sub(t *testing.T, id string) *fakeSub {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		b.mu.Lock()
		s := b.subs[id]
		b.mu.Unlock()
		if s != nil {
			return s
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("no subscription for %s", id)
	return nil
}

func (b *fakeBroker) AddBookmark(_ context.Context, id, comment string, p contracts.Principal) (contracts.Bookmark, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.bmErr != nil {
		return contracts.Bookmark{}, b.bmErr
	}
	b.bookmarks = append(b.bookmarks, id+"|"+comment+"|"+string(p.Source))
	return contracts.Bookmark{ID: "bm1", SessionID: id, Comment: comment, CreatedBy: p.Source}, nil
}

func (b *fakeBroker) GetSession(_ context.Context, id string) (contracts.Session, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, s := range b.sessions {
		if s.ID == id {
			s.Logging = b.logging[id]
			return s, nil
		}
	}
	return contracts.Session{}, contracts.Errf(contracts.ErrNotFound, "no session")
}

func (b *fakeBroker) SetLogging(_ context.Context, id string, on bool, _ contracts.Principal) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.logging[id] = on
	b.logCalls = append(b.logCalls, on)
	return nil
}

func (b *fakeBroker) snapshot() (bms []string, logs []bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.bookmarks...), append([]bool(nil), b.logCalls...)
}

// recordingAction records fires.
type recordingAction struct {
	typ   string
	mu    sync.Mutex
	fires []Fire
	err   error
	ch    chan Fire
}

func newRecorder(typ string) *recordingAction {
	return &recordingAction{typ: typ, ch: make(chan Fire, 100)}
}
func (a *recordingAction) Type() string { return a.typ }
func (a *recordingAction) Execute(_ context.Context, f *Fire, _ map[string]any) error {
	a.mu.Lock()
	a.fires = append(a.fires, *f)
	a.mu.Unlock()
	a.ch <- *f
	return a.err
}

func (a *recordingAction) wait(t *testing.T) Fire {
	t.Helper()
	select {
	case f := <-a.ch:
		return f
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for action")
	}
	return Fire{}
}

func (a *recordingAction) none(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case f := <-a.ch:
		t.Fatalf("unexpected fire: %+v", f.Line)
	case <-time.After(d):
	}
}

type fakeSyslog struct {
	ch  chan SyslogMessage
	err error
}

func (s *fakeSyslog) Messages(ctx context.Context) (<-chan SyslogMessage, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.ch, nil
}

type fakeVendors map[string][]VendorPattern

func (v fakeVendors) VendorPatterns(vendor string) []VendorPattern { return v[vendor] }

type fakeResolver struct{ info SessionInfo }

func (r fakeResolver) ResolveSession(_ context.Context, s contracts.Session) (SessionInfo, error) {
	return r.info, nil
}

type fakeHosts map[string]SessionInfo

func (h fakeHosts) ResolveHost(_ context.Context, host string) (SessionInfo, bool) {
	i, ok := h[host]
	return i, ok
}

type memPersister struct {
	mu      sync.Mutex
	m       map[string]Trigger
	err     error
	loadErr error
}

func (p *memPersister) LoadTriggers(context.Context) ([]Trigger, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.loadErr != nil {
		return nil, p.loadErr
	}
	var out []Trigger
	for _, t := range p.m {
		out = append(out, t)
	}
	return out, nil
}
func (p *memPersister) SaveTrigger(_ context.Context, t Trigger) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return p.err
	}
	if p.m == nil {
		p.m = map[string]Trigger{}
	}
	p.m[t.ID] = t
	return nil
}
func (p *memPersister) DeleteTrigger(_ context.Context, id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return p.err
	}
	delete(p.m, id)
	return nil
}
