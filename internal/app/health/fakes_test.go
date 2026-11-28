package health

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type waiter struct {
	at time.Time
	ch chan time.Time
}

type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	tickers []*fakeTicker
	waiters []waiter
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Date(2026, 3, 4, 10, 0, 0, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	c.waiters = append(c.waiters, waiter{c.now.Add(d), ch})
	return ch
}

func (c *fakeClock) waiting() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.waiters)
}

func (c *fakeClock) NewTicker(time.Duration) Ticker {
	t := &fakeTicker{ch: make(chan time.Time, 1)}
	c.mu.Lock()
	c.tickers = append(c.tickers, t)
	c.mu.Unlock()
	return t
}

// Advance moves time and fires due After waiters.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var keep []waiter
	for _, w := range c.waiters {
		if !w.at.After(c.now) {
			w.ch <- c.now
		} else {
			keep = append(keep, w)
		}
	}
	c.waiters = keep
	c.mu.Unlock()
}

func (c *fakeClock) Tick() {
	c.mu.Lock()
	ts := append([]*fakeTicker(nil), c.tickers...)
	c.mu.Unlock()
	for _, t := range ts {
		select {
		case t.ch <- time.Time{}:
		default:
		}
	}
}

type fakeTicker struct{ ch chan time.Time }

func (t *fakeTicker) C() <-chan time.Time { return t.ch }
func (t *fakeTicker) Stop()               {}

type fakeAgent struct {
	mu    sync.Mutex
	snap  AgentSnapshot
	err   error
	calls int
}

func (a *fakeAgent) SystemHealth(context.Context) (AgentSnapshot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	return a.snap, a.err
}

func (a *fakeAgent) set(f func(*AgentSnapshot)) {
	a.mu.Lock()
	f(&a.snap)
	a.mu.Unlock()
}

func (a *fakeAgent) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls
}

type fakeUSB struct {
	topo contracts.USBNode
	err  error
}

func (u *fakeUSB) USBTopology(context.Context) (contracts.USBNode, error) { return u.topo, u.err }

type fakePub struct {
	mu  sync.Mutex
	evs []contracts.Event
	err error
	seq int
}

func (p *fakePub) Publish(_ context.Context, ev contracts.Event) (contracts.Event, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return ev, p.err
	}
	p.seq++
	ev.ID = "ev" + string(rune('0'+p.seq%10))
	p.evs = append(p.evs, ev)
	return ev, nil
}

func (p *fakePub) types() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, e := range p.evs {
		out = append(out, e.Type+":"+e.Severity)
	}
	return out
}

func (p *fakePub) reset() {
	p.mu.Lock()
	p.evs = nil
	p.mu.Unlock()
}

type note struct {
	target string
	ev     contracts.Event
}

type fakeNotifier struct {
	mu    sync.Mutex
	notes []note
	err   error
}

func (n *fakeNotifier) Notify(_ context.Context, id string, ev contracts.Event) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.notes = append(n.notes, note{id, ev})
	return n.err
}

func (n *fakeNotifier) types() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var out []string
	for _, x := range n.notes {
		out = append(out, x.target+"/"+x.ev.Type)
	}
	return out
}

type fakeStore struct {
	m      map[string][]byte
	getErr error
	setErr error
}

func (s *fakeStore) Get(_ context.Context, key string, out any) error {
	if s.getErr != nil {
		return s.getErr
	}
	b, ok := s.m[key]
	if !ok {
		return contracts.Errf(contracts.ErrNotFound, "missing")
	}
	return json.Unmarshal(b, out)
}

func (s *fakeStore) Set(_ context.Context, key string, v any) error {
	if s.setErr != nil {
		return s.setErr
	}
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	s.m[key] = b
	return nil
}

type harness struct {
	m     *Monitor
	clk   *fakeClock
	agent *fakeAgent
	usb   *fakeUSB
	pub   *fakePub
	not   *fakeNotifier
	svcs  []contracts.Health
	smu   sync.Mutex
}

func healthySnap() AgentSnapshot {
	return AgentSnapshot{
		CPUPercent: 12, MemTotalBytes: 905 * mib, MemAvailBytes: 500 * mib,
		Temps:    []Temp{{Zone: "thermal_zone0", Celsius: 50}},
		Storage:  []Storage{{Path: "/", UsedPct: 40}, {Path: "/data", Error: "statfs failed"}},
		Throttle: &Throttle{},
		Net:      []NetIf{{Name: "eth0", Up: true, Addrs: []string{"192.0.2.10/24"}}},
	}
}

func newHarness(t *testing.T, mod func(*Options, *Thresholds)) *harness {
	t.Helper()
	h := &harness{clk: newFakeClock(), agent: &fakeAgent{snap: healthySnap()}, usb: &fakeUSB{topo: contracts.USBNode{Kind: "root"}},
		pub: &fakePub{}, not: &fakeNotifier{}}
	th := DefaultThresholds()
	th.NotifyTargets = []string{"ntg_1"}
	o := Options{
		Agent: h.agent, USB: h.usb, Events: h.pub, Notifier: h.not, Clock: h.clk, Thresholds: &th,
		Services: ServiceHealthFunc(func(context.Context) []contracts.Health {
			h.smu.Lock()
			defer h.smu.Unlock()
			return append([]contracts.Health(nil), h.svcs...)
		}),
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if mod != nil {
		mod(&o, &th)
	}
	m, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	h.m = m
	return h
}

func (h *harness) setServices(s ...contracts.Health) {
	h.smu.Lock()
	h.svcs = s
	h.smu.Unlock()
}

// poll advances the clock by d and polls.
func (h *harness) poll(d time.Duration) {
	h.clk.Advance(d)
	h.m.Poll(context.Background())
}

func (h *harness) cond(name string) (Condition, bool) {
	for _, c := range h.m.Conditions(true) {
		if c.Name == name {
			return c, true
		}
	}
	return Condition{}, false
}
