package inventory

import (
	"context"
	"io"
	"log/slog"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// fortiStatus is FortiGate "get system status" output with fake identifiers.
const fortiStatus = "Version: FortiGate-60F v7.4.3,build2573,240201 (GA.F)\r\n" +
	"Serial-Number: FGT60F0000000001\r\n" +
	"Hostname: FGT-LAB-A\r\n" +
	"Current HA mode: standalone\r\n" +
	"FGT-LAB-A # "

var (
	regOnce sync.Once
	reg     *vendor.Registry
	regErr  error
)

func testRegistry(t testing.TB) *vendor.Registry {
	t.Helper()
	regOnce.Do(func() { reg, regErr = vendor.Load(vendor.Options{}) })
	if regErr != nil {
		t.Fatal(regErr)
	}
	return reg
}

// ---- clock ----

type fakeClock struct {
	mu      sync.Mutex
	now     time.Time
	tickers []*fakeTicker
	afters  []time.Duration
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	c.afters = append(c.afters, d)
	c.now = c.now.Add(d)
	n := c.now
	c.mu.Unlock()
	ch := make(chan time.Time, 1)
	ch <- n
	return ch
}

func (c *fakeClock) NewTicker(time.Duration) Ticker {
	t := &fakeTicker{ch: make(chan time.Time, 1)}
	c.mu.Lock()
	c.tickers = append(c.tickers, t)
	c.mu.Unlock()
	return t
}

// Tick fires every live ticker (non-blocking).
func (c *fakeClock) Tick() {
	c.mu.Lock()
	ts := append([]*fakeTicker(nil), c.tickers...)
	n := c.now
	c.mu.Unlock()
	for _, t := range ts {
		t.fire(n)
	}
}

type fakeTicker struct {
	mu      sync.Mutex
	ch      chan time.Time
	stopped bool
}

func (t *fakeTicker) C() <-chan time.Time { return t.ch }
func (t *fakeTicker) Stop() {
	t.mu.Lock()
	t.stopped = true
	t.mu.Unlock()
}
func (t *fakeTicker) fire(n time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stopped {
		return
	}
	select {
	case t.ch <- n:
	default:
	}
}

// ---- devices ----

type fakeDevices struct {
	mu        sync.Mutex
	m         map[string]contracts.Device
	getErr    error
	applyErr  error
	updateErr error
	applies   int
	createErr error
	findErr   error
	seq       int
	created   []string
}

func newFakeDevices(devs ...contracts.Device) *fakeDevices {
	f := &fakeDevices{m: map[string]contracts.Device{}}
	for _, d := range devs {
		f.m[d.ID] = d
	}
	return f
}

func (f *fakeDevices) Get(_ context.Context, id string) (contracts.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return contracts.Device{}, f.getErr
	}
	d, ok := f.m[id]
	if !ok {
		return d, contracts.Errf(contracts.ErrNotFound, "device "+id+" not found")
	}
	return d, nil
}

// ApplyFingerprint mirrors db.MergeInventory (skips locked and empty).
func (f *fakeDevices) ApplyFingerprint(_ context.Context, id string, fp contracts.DeviceInventory) (contracts.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.applyErr != nil {
		return contracts.Device{}, f.applyErr
	}
	d, ok := f.m[id]
	if !ok {
		return d, contracts.Errf(contracts.ErrNotFound, "device "+id+" not found")
	}
	for _, n := range fieldNames {
		dst, src := fieldPtr(&d.Inventory, n), fieldPtr(&fp, n)
		if dst.Locked || src.Value == "" {
			continue
		}
		dst.Value, dst.Source = src.Value, "fingerprint"
	}
	f.m[id] = d
	f.applies++
	return d, nil
}

func (f *fakeDevices) Update(_ context.Context, dv contracts.Device) (contracts.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.updateErr != nil {
		return dv, f.updateErr
	}
	if _, ok := f.m[dv.ID]; !ok {
		return dv, contracts.Errf(contracts.ErrNotFound, "device not found")
	}
	f.m[dv.ID] = dv
	return dv, nil
}

func (f *fakeDevices) inv(id string) contracts.DeviceInventory {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.m[id].Inventory
}

func (f *fakeDevices) setInv(id string, inv contracts.DeviceInventory) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d := f.m[id]
	d.Inventory = inv
	f.m[id] = d
}

// ---- broker ----

type fakeSub struct {
	ch     chan contracts.Frame
	once   sync.Once
	closed chan struct{}
}

func (s *fakeSub) Frames() <-chan contracts.Frame { return s.ch }
func (s *fakeSub) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

type sentTX struct {
	session string
	data    string
	p       contracts.Principal
}

type fakeBroker struct {
	mu        sync.Mutex
	sessions  map[string]contracts.Session
	subs      map[string][]*fakeSub
	attachErr error
	listErr   error
	sendErr   map[string]error // by command text
	sent      []sentTX
	attaches  []contracts.Principal
}

func newFakeBroker(ss ...contracts.Session) *fakeBroker {
	b := &fakeBroker{sessions: map[string]contracts.Session{}, subs: map[string][]*fakeSub{}, sendErr: map[string]error{}}
	for _, s := range ss {
		b.sessions[s.ID] = s
	}
	return b
}

func (b *fakeBroker) ListSessions(context.Context) ([]contracts.Session, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.listErr != nil {
		return nil, b.listErr
	}
	out := make([]contracts.Session, 0, len(b.sessions))
	for _, s := range b.sessions {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (b *fakeBroker) GetSession(_ context.Context, id string) (contracts.Session, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.sessions[id]
	if !ok {
		return s, contracts.Errf(contracts.ErrNotFound, "session not found")
	}
	return s, nil
}

func (b *fakeBroker) Attach(_ context.Context, id string, p contracts.Principal, _ uint64, interactive bool) (contracts.Subscription, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.attachErr != nil {
		return nil, b.attachErr
	}
	if interactive {
		panic("inventory must attach non-interactively")
	}
	s := &fakeSub{ch: make(chan contracts.Frame, 64), closed: make(chan struct{})}
	b.subs[id] = append(b.subs[id], s)
	b.attaches = append(b.attaches, p)
	return s, nil
}

func (b *fakeBroker) Send(_ context.Context, id string, req contracts.TXRequest) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.sendErr[string(req.Data)]; err != nil {
		return err
	}
	b.sent = append(b.sent, sentTX{id, string(req.Data), req.Principal})
	return nil
}

func (b *fakeBroker) sub(id string) *fakeSub {
	b.mu.Lock()
	defer b.mu.Unlock()
	l := b.subs[id]
	if len(l) == 0 {
		return nil
	}
	return l[len(l)-1]
}

func (b *fakeBroker) subCount(id string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs[id])
}

func (b *fakeBroker) sentData() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for _, s := range b.sent {
		out = append(out, s.data)
	}
	return out
}

func (b *fakeBroker) rx(t *testing.T, id, data string) {
	t.Helper()
	s := b.sub(id)
	if s == nil {
		t.Fatalf("no subscription for %s", id)
	}
	s.ch <- contracts.Frame{Dir: contracts.DirRX, Data: []byte(data)}
}

// ---- resolver / events ----

type fakeResolver struct {
	mu  sync.Mutex
	m   map[string][2]string // session -> device, adapter
	err error
}

func (r *fakeResolver) ResolveDevice(_ context.Context, s contracts.Session) (string, string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.err != nil {
		return "", "", r.err
	}
	v := r.m[s.ID]
	return v[0], v[1], nil
}

func (r *fakeResolver) set(sess, dev, ad string) {
	r.mu.Lock()
	r.m[sess] = [2]string{dev, ad}
	r.mu.Unlock()
}

type fakeEvents struct {
	mu  sync.Mutex
	evs []contracts.Event
	err error
}

func (f *fakeEvents) Publish(_ context.Context, ev contracts.Event) (contracts.Event, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return ev, f.err
	}
	f.evs = append(f.evs, ev)
	return ev, nil
}

func (f *fakeEvents) list() []contracts.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]contracts.Event(nil), f.evs...)
}

// ---- harness ----

type harness struct {
	svc *Service
	clk *fakeClock
	dev *fakeDevices
	br  *fakeBroker
	res *fakeResolver
	ev  *fakeEvents
}

func serialSession(id string) contracts.Session {
	return contracts.Session{ID: id, Kind: contracts.KindSerial, Target: "ad-" + id, State: contracts.SessionActive}
}

func newHarness(t *testing.T, mod func(*Options)) *harness {
	t.Helper()
	h := &harness{
		clk: newFakeClock(),
		dev: newFakeDevices(contracts.Device{ID: "dev1", Name: "FGT-LAB-A"}, contracts.Device{ID: "dev2", Name: "SW-LAB-B"}),
		br:  newFakeBroker(serialSession("s1")),
		res: &fakeResolver{m: map[string][2]string{"s1": {"dev1", "ad-s1"}}},
		ev:  &fakeEvents{},
	}
	o := Options{
		Registry: func() *vendor.Registry { return testRegistry(t) },
		Devices:  h.dev, Sessions: h.br, Resolver: h.res, Events: h.ev, Clock: h.clk,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	if mod != nil {
		mod(&o)
	}
	svc, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	h.svc = svc
	t.Cleanup(svc.Close)
	return h
}

// waitFor polls cond, firing clock ticks in between.
func (h *harness) waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timeout waiting for %s", what)
		}
		h.clk.Tick()
		time.Sleep(2 * time.Millisecond)
	}
}

func (h *harness) watch(t *testing.T, id string) {
	t.Helper()
	sess, err := h.br.GetSession(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := h.svc.Watch(context.Background(), sess)
	if err != nil || !ok {
		t.Fatalf("watch %s: %v %v", id, ok, err)
	}
}
