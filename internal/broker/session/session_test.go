package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/broker/backend"
	"github.com/perrosenlind/consoleserver/internal/broker/backend/fake"
	"github.com/perrosenlind/consoleserver/internal/broker/store"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const adapter = "FT000001"

var ctxb = context.Background()

func web(id string) contracts.Principal {
	return contracts.Principal{Name: "anonymous", Source: contracts.SourceWeb, ClientID: id}
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

type env struct {
	m     *Manager
	fb    *fake.Backend
	st    *store.Memory
	logs  *fakeLogs
	clock *clock
}

func newEnv(t *testing.T, mod func(*Config)) *env {
	t.Helper()
	e := &env{fb: fake.New(), st: store.NewMemory(), logs: &fakeLogs{}, clock: &clock{t: time.Now().UTC()}}
	e.fb.AddPort(adapter)
	cfg := Config{Backend: e.fb, Store: e.st, Logs: e.logs.factory, Now: e.clock.Now, SweepInterval: time.Hour}
	if mod != nil {
		mod(&cfg)
	}
	e.m = New(cfg)
	t.Cleanup(func() { e.m.Shutdown(ctxb) })
	return e
}

func (e *env) open(t *testing.T) contracts.Session {
	t.Helper()
	s, err := e.m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter, Principal: web("opener")})
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "stream connected", func() bool { return e.fb.StreamCount(adapter) == 1 })
	return s
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

// collect reads frames until pred is satisfied.
func collect(t *testing.T, sub contracts.Subscription, pred func([]contracts.Frame) bool) []contracts.Frame {
	t.Helper()
	var got []contracts.Frame
	timeout := time.After(3 * time.Second)
	for !pred(got) {
		select {
		case f, ok := <-sub.Frames():
			if !ok {
				t.Fatalf("subscription closed; got %d frames", len(got))
			}
			got = append(got, f)
		case <-timeout:
			t.Fatalf("timeout collecting frames; got %+v", got)
		}
	}
	return got
}

func rxText(fs []contracts.Frame) string {
	var b bytes.Buffer
	for _, f := range fs {
		if f.Dir == contracts.DirRX {
			b.Write(f.Data)
		}
	}
	return b.String()
}

func hasEvent(fs []contracts.Frame, typ contracts.SessionEventType) *contracts.SessionEvent {
	for _, f := range fs {
		if f.Dir == contracts.DirEvent && f.Event != nil && f.Event.Type == typ {
			return f.Event
		}
	}
	return nil
}

func ringEvents(s *Session, typ contracts.SessionEventType) []contracts.SessionEvent {
	fs, _, _ := s.Ring().Read(0, 0)
	var out []contracts.SessionEvent
	for _, f := range fs {
		if f.Dir == contracts.DirEvent && f.Event.Type == typ {
			out = append(out, *f.Event)
		}
	}
	return out
}

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

// --- fakes --------------------------------------------------------------------

type fakeSink struct {
	mu     sync.Mutex
	frames []contracts.Frame
	closed bool
	full   bool
	over   func(uint64)
}

func (f *fakeSink) Offer(fr contracts.Frame) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.full {
		f.over(1)
		return false
	}
	f.frames = append(f.frames, fr)
	return true
}
func (f *fakeSink) Close() error { f.mu.Lock(); f.closed = true; f.mu.Unlock(); return nil }

type fakeLogs struct {
	mu    sync.Mutex
	sinks []*fakeSink
	keys  []string
	fail  bool
}

func (l *fakeLogs) factory(sid, key string, over func(uint64)) (LogSink, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail {
		return nil, errors.New("disk full")
	}
	s := &fakeSink{over: over}
	l.sinks = append(l.sinks, s)
	l.keys = append(l.keys, key)
	return s, nil
}

func (l *fakeLogs) count() int { l.mu.Lock(); defer l.mu.Unlock(); return len(l.sinks) }
func (l *fakeLogs) last() *fakeSink {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.sinks) == 0 {
		return nil
	}
	return l.sinks[len(l.sinks)-1]
}

// netEP is a fake SSH/Telnet endpoint.
type netEP struct {
	mu     sync.Mutex
	tx     []byte
	rx     chan []byte
	end    chan error
	closed bool
	cols   int
}

func newNetEP() *netEP { return &netEP{rx: make(chan []byte, 16), end: make(chan error, 1)} }

func (n *netEP) Run(ctx context.Context, s backend.Sink) error {
	s.State(contracts.SessionActive)
	for {
		select {
		case <-ctx.Done():
			return nil
		case d := <-n.rx:
			s.RX(0, d)
		case err := <-n.end:
			return err
		}
	}
}
func (n *netEP) Write(_ context.Context, p []byte) error {
	n.mu.Lock()
	n.tx = append(n.tx, p...)
	n.mu.Unlock()
	return nil
}
func (n *netEP) Resize(_ context.Context, c, r int) error {
	n.mu.Lock()
	n.cols = c
	n.mu.Unlock()
	return nil
}
func (n *netEP) Close(context.Context) error { n.mu.Lock(); n.closed = true; n.mu.Unlock(); return nil }

// --- tests --------------------------------------------------------------------

func TestOneSessionPerPortAndPersistence(t *testing.T) {
	e := newEnv(t, nil)
	s1 := e.open(t)
	s2, err := e.m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter})
	if err != nil || s2.ID != s1.ID {
		t.Fatalf("second open returned %v %v", s2.ID, err)
	}
	if e.fb.Opens() != 1 {
		t.Fatalf("port opened %d times", e.fb.Opens())
	}
	if s1.Title != adapter || s1.TXMode != contracts.TXShared {
		t.Fatalf("snapshot %+v", s1)
	}

	browser, _ := e.m.Attach(ctxb, s1.ID, web("browser"), 0, true)
	other, _ := e.m.Attach(ctxb, s1.ID, contracts.Principal{Source: contracts.SourceMCP, ClientID: "mcp"}, 0, false)
	e.fb.InjectRX(adapter, []byte("login: "))
	for _, sub := range []contracts.Subscription{browser, other} {
		collect(t, sub, func(f []contracts.Frame) bool { return rxText(f) == "login: " })
	}
	// Browser disappears: session keeps running.
	browser.Close()
	e.fb.InjectRX(adapter, []byte("more"))
	collect(t, other, func(f []contracts.Frame) bool { return rxText(f) == "more" })
	got, err := e.m.GetSession(ctxb, s1.ID)
	if err != nil || got.State != contracts.SessionActive || len(got.Clients) != 1 {
		t.Fatalf("after detach %+v %v", got, err)
	}
	// Late joiner can replay history from seq 1.
	late, _ := e.m.Attach(ctxb, s1.ID, web("late"), 1, false)
	defer late.Close()
	collect(t, late, func(f []contracts.Frame) bool { return rxText(f) == "login: more" })
	list, _ := e.m.ListSessions(ctxb)
	if len(list) != 1 {
		t.Fatal("list")
	}
	other.Close()
}

func TestTXOrderingConcurrentSenders(t *testing.T) {
	e := newEnv(t, nil)
	s := e.open(t)
	const senders, per = 8, 50
	var wg sync.WaitGroup
	for i := 0; i < senders; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < per; j++ {
				if err := e.m.Send(ctxb, s.ID, contracts.TXRequest{Data: []byte(fmt.Sprintf("<%d:%d>", i, j)), Principal: web(fmt.Sprint("c", i))}); err != nil {
					t.Error(err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	// The order the agent received equals the TX echo order in the ring.
	sess, _ := e.m.Session(s.ID)
	fs, _, _ := sess.Ring().Read(0, 0)
	var echo bytes.Buffer
	last := map[string]int{}
	for _, f := range fs {
		if f.Dir != contracts.DirTX {
			continue
		}
		echo.Write(f.Data)
		var i, j int
		fmt.Sscanf(string(f.Data), "<%d:%d>", &i, &j)
		if f.Client != fmt.Sprint("c", i) || f.Source != contracts.SourceWeb {
			t.Fatalf("attribution %+v", f)
		}
		if prev, ok := last[f.Client]; ok && j != prev+1 {
			t.Fatalf("per-sender order broken for %s: %d after %d", f.Client, j, prev)
		}
		last[f.Client] = j
	}
	if !bytes.Equal(echo.Bytes(), e.fb.TX(adapter)) {
		t.Fatal("ring echo order differs from write order")
	}
	if echo.Len() == 0 || len(last) != senders {
		t.Fatal("missing tx")
	}
}

func TestTXModes(t *testing.T) {
	e := newEnv(t, nil)
	s := e.open(t)
	send := func(p contracts.Principal) error {
		return e.m.Send(ctxb, s.ID, contracts.TXRequest{Data: []byte("x"), Principal: p})
	}
	if err := send(web("a")); err != nil {
		t.Fatal(err)
	}
	if err := e.m.SetTXMode(ctxb, s.ID, contracts.TXExclusive, "a", web("admin")); err != nil {
		t.Fatal(err)
	}
	if err := send(web("a")); err != nil {
		t.Fatalf("owner denied: %v", err)
	}
	if err := send(web("b")); code(err) != contracts.ErrTXDenied {
		t.Fatalf("non-owner: %v", err)
	}
	if err := e.m.SetTXMode(ctxb, s.ID, contracts.TXReadOnly, "", web("admin")); err != nil {
		t.Fatal(err)
	}
	if err := send(web("a")); code(err) != contracts.ErrTXDenied {
		t.Fatalf("readonly: %v", err)
	}
	if err := send(contracts.Principal{Name: "system", Source: contracts.SourceSystem}); err != nil {
		t.Fatalf("system in readonly: %v", err)
	}
	// Exclusive defaults owner to caller; invalid inputs.
	if err := e.m.SetTXMode(ctxb, s.ID, contracts.TXExclusive, "", web("me")); err != nil {
		t.Fatal(err)
	}
	if snap, _ := e.m.GetSession(ctxb, s.ID); snap.TXOwner != "me" || snap.TXMode != contracts.TXExclusive {
		t.Fatalf("%+v", snap)
	}
	if err := e.m.SetTXMode(ctxb, s.ID, contracts.TXExclusive, "", contracts.Principal{}); code(err) != contracts.ErrInvalid {
		t.Fatal("exclusive without owner")
	}
	if err := e.m.SetTXMode(ctxb, s.ID, "bogus", "", web("me")); code(err) != contracts.ErrInvalid {
		t.Fatal("bogus mode")
	}
	// Same mode again: no new event.
	sess, _ := e.m.Session(s.ID)
	n := len(ringEvents(sess, contracts.EvModeChanged))
	e.m.SetTXMode(ctxb, s.ID, contracts.TXExclusive, "me", web("me"))
	if len(ringEvents(sess, contracts.EvModeChanged)) != n || n != 3 {
		t.Fatalf("mode events %d", n)
	}
	eventually(t, "audit", func() bool {
		for _, ev := range e.st.Events("audit") {
			if ev.Type == "session.tx_mode_changed" {
				return true
			}
		}
		return false
	})
	if err := modeCheck(SessionInfo{TXMode: "weird"}, web("x")); code(err) != contracts.ErrTXDenied {
		t.Fatal("unknown mode should deny")
	}
}

func TestTXFiltersAndLimits(t *testing.T) {
	release := make(chan struct{})
	var calls int
	var mu sync.Mutex
	filters := []TXFilter{
		TXFilterFunc(func(ctx context.Context, s SessionInfo, r contracts.TXRequest) (Decision, error) {
			mu.Lock()
			calls++
			mu.Unlock()
			switch string(r.Data) {
			case "block":
				return Decision{Action: Block, RuleID: "r1", Reason: "nope"}, nil
			case "approve":
				return Decision{Action: NeedsApproval, RuleID: "r2", ApprovalID: "ap1"}, nil
			case "err":
				return Decision{}, errors.New("filter broke")
			case "weird":
				return Decision{Action: 99}, nil
			case "wait":
				<-release
			}
			if s.Kind != contracts.KindSerial || s.AdapterID != adapter {
				return Decision{}, errors.New("bad info")
			}
			return Decision{Action: Allow}, nil
		}),
	}
	e := newEnv(t, func(c *Config) { c.Filters = filters; c.TXQueue = 2; c.MaxTXBytes = 8 })
	s := e.open(t)
	send := func(d string) error {
		return e.m.Send(ctxb, s.ID, contracts.TXRequest{Data: []byte(d), Principal: web("a")})
	}
	var ce *contracts.Error
	if err := send("block"); !errors.As(err, &ce) || ce.Code != contracts.ErrRiskBlocked || ce.Details["rule_id"] != "r1" {
		t.Fatalf("block: %v", err)
	}
	if err := send("approve"); !errors.As(err, &ce) || ce.Code != contracts.ErrApprovalRequired || ce.Details["approval_id"] != "ap1" {
		t.Fatalf("approve: %v", err)
	}
	if err := send("err"); err == nil || err.Error() != "filter broke" {
		t.Fatalf("err: %v", err)
	}
	if err := send("weird"); code(err) != contracts.ErrInternal {
		t.Fatalf("weird: %v", err)
	}
	if err := send("toolongdata"); code(err) != contracts.ErrInvalid {
		t.Fatal("max bytes")
	}
	if err := send(""); err != nil {
		t.Fatal("empty send")
	}
	if len(e.fb.TX(adapter)) != 0 {
		t.Fatal("blocked data reached the port")
	}
	if Allow.String() != "allow" || Block.String() != "block" || NeedsApproval.String() != "needs_approval" || Action(9).String() != "unknown" {
		t.Fatal("action strings")
	}
	// Fill the bounded queue: worker blocked on "wait", queue holds 2 more.
	errs := make(chan error, 4)
	go func() { errs <- send("wait") }()
	eventually(t, "worker busy", func() bool { mu.Lock(); defer mu.Unlock(); return calls == 5 })
	go func() { errs <- send("q1") }()
	go func() { errs <- send("q2") }()
	eventually(t, "queue full", func() bool {
		sess, _ := e.m.Session(s.ID)
		return len(sess.txq) == 2
	})
	if err := send("q3"); code(err) != contracts.ErrResourceLimit {
		t.Fatalf("queue full: %v", err)
	}
	// Cancelled caller while queued.
	cctx, cancel := context.WithCancel(ctxb)
	cancel()
	if err := e.m.Send(cctx, s.ID, contracts.TXRequest{Data: []byte("x"), Principal: web("a")}); err == nil {
		t.Fatal("cancelled ctx accepted")
	}
	close(release)
	for i := 0; i < 3; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if string(e.fb.TX(adapter)) != "waitq1q2" && string(e.fb.TX(adapter)) != "waitq2q1" {
		t.Fatalf("tx %q", e.fb.TX(adapter))
	}
	eventually(t, "risk audit", func() bool { return len(e.st.Events("risk")) == 2 })
}

func TestConfigLockFlow(t *testing.T) {
	e := newEnv(t, nil)
	s := e.open(t)
	st := contracts.SerialSettings{Baud: 115200, DataBits: 8, Parity: contracts.ParityNone, StopBits: 1, Flow: contracts.FlowNone}
	if err := e.m.ApplySettings(ctxb, s.ID, st, web("a")); code(err) != contracts.ErrLocked {
		t.Fatalf("settings without lock: %v", err)
	}
	if err := e.m.SetLines(ctxb, s.ID, contracts.ModemLines{DTR: true}, web("a")); code(err) != contracts.ErrLocked {
		t.Fatal("lines without lock")
	}
	// BREAK does not need the lock.
	if err := e.m.SendBreak(ctxb, s.ID, 0, web("a")); err != nil {
		t.Fatal(err)
	}
	if err := e.m.SendBreak(ctxb, s.ID, time.Minute, web("a")); code(err) != contracts.ErrInvalid {
		t.Fatal("long break")
	}
	if b := e.fb.Breaks(adapter); len(b) != 1 || b[0] != 250*time.Millisecond {
		t.Fatalf("breaks %v", b)
	}
	le, err := e.m.AcquireConfigLock(ctxb, s.ID, web("a"), 0)
	if err != nil || le.Holder != "a" {
		t.Fatal(err)
	}
	if _, err := e.m.AcquireConfigLock(ctxb, s.ID, web("b"), 0); code(err) != contracts.ErrLocked {
		t.Fatal("double acquire")
	}
	if err := e.m.ApplySettings(ctxb, s.ID, st, web("b")); code(err) != contracts.ErrLocked {
		t.Fatal("non-holder applied")
	}
	if err := e.m.ApplySettings(ctxb, s.ID, contracts.SerialSettings{Baud: 9600, DataBits: 9}, web("a")); code(err) != contracts.ErrInvalid {
		t.Fatal("invalid settings")
	}
	if err := e.m.ApplySettings(ctxb, s.ID, st, web("a")); err != nil {
		t.Fatal(err)
	}
	if info, _ := e.fb.Info(adapter); info.Settings.Baud != 115200 {
		t.Fatal("not applied")
	}
	if err := e.m.SetLines(ctxb, s.ID, contracts.ModemLines{DTR: true, RTS: true}, web("a")); err != nil {
		t.Fatal(err)
	}
	gs, gl, err := e.m.PortState(ctxb, s.ID)
	if err != nil || gs.Baud != 115200 || !gl.DTR {
		t.Fatal(gs, gl, err)
	}
	if _, err := e.m.HeartbeatConfigLock(ctxb, s.ID, web("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.ForceTakeoverConfigLock(ctxb, s.ID, web("b"), time.Second); err != nil {
		t.Fatal(err)
	}
	if err := e.m.ForceReleaseConfigLock(ctxb, s.ID, web("admin")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.AcquireConfigLock(ctxb, s.ID, web("c"), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := e.m.ReleaseConfigLock(ctxb, s.ID, web("c")); err != nil {
		t.Fatal(err)
	}
	// Expiry via sweeper with the fake clock.
	e.m.AcquireConfigLock(ctxb, s.ID, web("d"), 5*time.Second)
	e.clock.Add(6 * time.Second)
	e.m.Sweep()
	if snap, _ := e.m.GetSession(ctxb, s.ID); snap.ConfigLock != nil {
		t.Fatal("lock not expired")
	}
	sess, _ := e.m.Session(s.ID)
	kinds := []string{}
	for _, ev := range ringEvents(sess, contracts.EvLockChanged) {
		kinds = append(kinds, ev.Data["kind"].(string))
	}
	want := "[acquired force_takeover force_released acquired released acquired expired]"
	if fmt.Sprint(kinds) != want {
		t.Fatalf("lock events %v", kinds)
	}
	eventually(t, "lock audit", func() bool { return len(e.st.Events("lock")) == 7 })
	if len(ringEvents(sess, contracts.EvSettings)) != 1 || len(ringEvents(sess, contracts.EvLines)) != 1 || len(ringEvents(sess, contracts.EvBreak)) != 1 {
		t.Fatal("control events missing")
	}
}

func TestLockAutoReleaseOnLastDetach(t *testing.T) {
	e := newEnv(t, nil)
	s := e.open(t)
	a1, _ := e.m.Attach(ctxb, s.ID, web("a"), 0, true)
	a2, _ := e.m.Attach(ctxb, s.ID, web("a"), 0, true) // second tab, same client
	e.m.AcquireConfigLock(ctxb, s.ID, web("a"), 0)
	a1.Close()
	if snap, _ := e.m.GetSession(ctxb, s.ID); snap.ConfigLock == nil {
		t.Fatal("released while holder still attached")
	}
	a2.Close()
	if snap, _ := e.m.GetSession(ctxb, s.ID); snap.ConfigLock != nil {
		t.Fatal("not released on last detach")
	}
	sess, _ := e.m.Session(s.ID)
	evs := ringEvents(sess, contracts.EvLockChanged)
	if evs[len(evs)-1].Data["kind"] != "auto_released" {
		t.Fatalf("%+v", evs)
	}
	if len(ringEvents(sess, contracts.EvDetach)) != 2 || len(ringEvents(sess, contracts.EvAttach)) != 2 {
		t.Fatal("attach/detach events")
	}
	// ctx cancellation detaches too.
	cctx, cancel := context.WithCancel(ctxb)
	sub, _ := e.m.Attach(cctx, s.ID, web("x"), 0, false)
	cancel()
	eventually(t, "ctx detach", func() bool {
		snap, _ := e.m.GetSession(ctxb, s.ID)
		return len(snap.Clients) == 0
	})
	for range sub.Frames() {
	}
}

func TestAgentReconnectResume(t *testing.T) {
	e := newEnv(t, nil)
	s := e.open(t)
	sub, _ := e.m.Attach(ctxb, s.ID, web("a"), 0, false)
	defer sub.Close()
	e.fb.InjectRX(adapter, []byte("1"))
	collect(t, sub, func(f []contracts.Frame) bool { return rxText(f) == "1" })
	e.fb.SetDown(true)
	fs := collect(t, sub, func(f []contracts.Frame) bool { return hasEvent(f, contracts.EvDeviceGone) != nil })
	_ = fs
	if snap, _ := e.m.GetSession(ctxb, s.ID); snap.State != contracts.SessionDegraded {
		t.Fatalf("state %s", snap.State)
	}
	if err := e.m.Send(ctxb, s.ID, contracts.TXRequest{Data: []byte("x"), Principal: web("a")}); code(err) != contracts.ErrUnavailable {
		t.Fatalf("send while agent down: %v", err)
	}
	e.fb.SetDown(false)
	e.fb.InjectRX(adapter, []byte("2"))
	e.fb.InjectRX(adapter, []byte("3"))
	got := collect(t, sub, func(f []contracts.Frame) bool { return rxText(f) == "23" })
	if hasEvent(got, contracts.EvDeviceBack) == nil {
		t.Fatal("no device_back")
	}
	// Agent-side gap and adapter unplug/replug.
	e.fb.InjectGap(adapter, 5)
	e.fb.Unplug(adapter)
	got = collect(t, sub, func(f []contracts.Frame) bool { return hasEvent(f, contracts.EvDeviceGone) != nil })
	if ev := hasEvent(got, contracts.EvGap); ev == nil || ev.Count != 5 {
		t.Fatalf("gap %+v", got)
	}
	eventually(t, "degraded", func() bool {
		snap, _ := e.m.GetSession(ctxb, s.ID)
		return snap.State == contracts.SessionDegraded
	})
	e.fb.Replug(adapter)
	collect(t, sub, func(f []contracts.Frame) bool { return hasEvent(f, contracts.EvDeviceBack) != nil })
	eventually(t, "active", func() bool {
		snap, _ := e.m.GetSession(ctxb, s.ID)
		return snap.State == contracts.SessionActive
	})
}

func TestBrokerRestartResumesFromPersistedCursor(t *testing.T) {
	fb := fake.New()
	fb.AddPort(adapter)
	st := store.NewMemory()
	m1 := New(Config{Backend: fb, Store: st, SweepInterval: time.Hour})
	s1, _ := m1.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter})
	eventually(t, "connected", func() bool { return fb.StreamCount(adapter) == 1 })
	fb.InjectRX(adapter, []byte("before"))
	sess, _ := m1.Session(s1.ID)
	eventually(t, "consumed", func() bool { return sess.portEP.LastSeq() == 1 })
	m1.Shutdown(ctxb)
	if info, _ := fb.Info(adapter); !info.Open {
		t.Fatal("shutdown closed the serial port")
	}
	if c, ok, _ := st.GetAgentCursor(ctxb, adapter); !ok || c != 1 {
		t.Fatalf("cursor %d %v", c, ok)
	}
	if _, err := m1.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter}); code(err) != contracts.ErrUnavailable {
		t.Fatal("open after shutdown")
	}
	// Output while the broker is down.
	fb.InjectRX(adapter, []byte("during"))
	m2 := New(Config{Backend: fb, Store: st, SweepInterval: time.Hour})
	defer m2.Shutdown(ctxb)
	s2, _ := m2.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter})
	sub, _ := m2.Attach(ctxb, s2.ID, web("a"), 0, false)
	defer sub.Close()
	sub2, _ := m2.Attach(ctxb, s2.ID, web("b"), 0, false)
	sub2.Close()
	sess2, _ := m2.Session(s2.ID)
	eventually(t, "backlog", func() bool {
		fs, _, _ := sess2.Ring().Read(0, 0)
		return rxText(fs) == "during"
	})
	m2.Sweep()
	if c, _, _ := st.GetAgentCursor(ctxb, adapter); c != 2 {
		t.Fatalf("cursor after sweep %d", c)
	}
}

func TestLoggingPolicy(t *testing.T) {
	bg := false
	resolver := resolverFunc(func(ctx context.Context, id string) (AdapterInfo, error) {
		return AdapterInfo{ID: id, Key: id, Settings: contracts.DefaultSerialSettings(), BackgroundLogging: bg}, nil
	})
	e := newEnv(t, func(c *Config) { c.Adapters = resolver })
	s := e.open(t)
	if e.logs.count() != 0 {
		t.Fatal("background logging must default off")
	}
	// Non-interactive attach does not start logging.
	mcp, _ := e.m.Attach(ctxb, s.ID, contracts.Principal{Source: contracts.SourceMCP}, 0, false)
	if e.logs.count() != 0 {
		t.Fatal("non-interactive started logging")
	}
	mcp.Close()
	web1, _ := e.m.Attach(ctxb, s.ID, web("w"), 0, true)
	if e.logs.count() != 1 || e.logs.keys[0] != adapter {
		t.Fatal("interactive attach did not start logging")
	}
	if snap, _ := e.m.GetSession(ctxb, s.ID); !snap.Logging {
		t.Fatal("snapshot logging")
	}
	e.fb.InjectRX(adapter, []byte("hello"))
	e.m.Send(ctxb, s.ID, contracts.TXRequest{Data: []byte("pw"), Principal: web("w")})
	sink := e.logs.last()
	eventually(t, "logged", func() bool {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		var rx, tx bool
		for _, f := range sink.frames {
			rx = rx || (f.Dir == contracts.DirRX && string(f.Data) == "hello" && f.Seq > 0)
			tx = tx || (f.Dir == contracts.DirTX && f.Source == contracts.SourceWeb)
		}
		return rx && tx
	})
	web1.Close()
	if !sink.closed {
		t.Fatal("log not closed after last interactive detach")
	}
	e.m.SetLogging(ctxb, s.ID, true, web("w"))
	if e.logs.count() != 2 {
		t.Fatal("explicit logging")
	}
	// Overflow → EvLogOverflow in the ring.
	sink2 := e.logs.last()
	sink2.mu.Lock()
	sink2.full = true
	sink2.mu.Unlock()
	e.fb.InjectRX(adapter, []byte("x"))
	sess, _ := e.m.Session(s.ID)
	eventually(t, "overflow event", func() bool { return len(ringEvents(sess, contracts.EvLogOverflow)) > 0 })
	sink2.mu.Lock()
	sink2.full = false
	sink2.mu.Unlock()
	e.m.SetLogging(ctxb, s.ID, false, web("w"))
	if !sink2.closed {
		t.Fatal("explicit off")
	}
	// Factory failure is tolerated.
	e.logs.fail = true
	e.m.SetLogging(ctxb, s.ID, true, web("w"))
	if snap, _ := e.m.GetSession(ctxb, s.ID); snap.Logging {
		t.Fatal("logging despite failing factory")
	}
	e.logs.fail = false
	e.m.SetLogging(ctxb, s.ID, false, web("w"))

	// Adapter with background logging logs from open.
	bg = true
	e.fb.AddPort("FT000002")
	s2, _ := e.m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: "FT000002"})
	if snap, _ := e.m.GetSession(ctxb, s2.ID); !snap.Logging {
		t.Fatal("background_logging adapter not logging")
	}
}

type resolverFunc func(ctx context.Context, id string) (AdapterInfo, error)

func (f resolverFunc) ResolveAdapter(ctx context.Context, id string) (AdapterInfo, error) {
	return f(ctx, id)
}

func TestShellSession(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.PTY = contracts.PTYOpenRequest{User: "csd-shell"} })
	s, err := e.m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindShell, Cols: 100, Rows: 30})
	if err != nil {
		t.Fatal(err)
	}
	if s.Target != "local" {
		t.Fatal("target")
	}
	key := "pty:1"
	eventually(t, "pty stream", func() bool { return e.fb.StreamCount(key) == 1 })
	if c, r := e.fb.PTYSize(key); c != 100 || r != 30 {
		t.Fatal("initial size", c, r)
	}
	if err := e.m.Resize(ctxb, s.ID, 120, 40); err != nil {
		t.Fatal(err)
	}
	if c, _ := e.fb.PTYSize(key); c != 120 {
		t.Fatal("resize")
	}
	if err := e.m.Resize(ctxb, s.ID, 0, 40); code(err) != contracts.ErrInvalid {
		t.Fatal("bad size")
	}
	if _, _, err := e.m.PortState(ctxb, s.ID); err == nil {
		t.Fatal("pty has no port state")
	}
	if err := e.m.ApplySettings(ctxb, s.ID, contracts.DefaultSerialSettings(), web("a")); code(err) != contracts.ErrInvalid {
		t.Fatal("settings on shell")
	}
	if err := e.m.SetLines(ctxb, s.ID, contracts.ModemLines{}, web("a")); code(err) != contracts.ErrInvalid {
		t.Fatal("lines on shell")
	}
	sub, _ := e.m.Attach(ctxb, s.ID, web("a"), 0, false)
	// The shell's agent goes away for good → session closes.
	e.fb.Restart()
	got := collect(t, sub, func(f []contracts.Frame) bool { return hasEvent(f, contracts.EvClosed) != nil })
	_ = got
	for range sub.Frames() {
	}
	eventually(t, "removed", func() bool { _, err := e.m.GetSession(ctxb, s.ID); return err != nil })
	rec, err := e.m.SessionRecord(ctxb, s.ID)
	if err != nil || rec.ClosedAt == nil || rec.LogKey != "shell-pty_1" {
		t.Fatalf("record %+v %v", rec, err)
	}
}

func TestNetSessionAndClose(t *testing.T) {
	ep := newNetEP()
	e := newEnv(t, func(c *Config) {
		c.NetDial = func(ctx context.Context, req contracts.OpenSessionRequest) (backend.Endpoint, error) {
			if req.Target == "fail" {
				return nil, contracts.Errf(contracts.ErrUnavailable, "refused")
			}
			return ep, nil
		}
	})
	if _, err := e.m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: "fail"}); code(err) != contracts.ErrUnavailable {
		t.Fatal("dial failure")
	}
	if _, err := e.m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSSH}); code(err) != contracts.ErrInvalid {
		t.Fatal("empty target")
	}
	s, err := e.m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSSH, Target: "192.0.2.10", Title: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Title != "lab" {
		t.Fatal("title")
	}
	sub, _ := e.m.Attach(ctxb, s.ID, web("a"), 0, false)
	ep.rx <- []byte("$ ")
	collect(t, sub, func(f []contracts.Frame) bool { return rxText(f) == "$ " })
	if err := e.m.Send(ctxb, s.ID, contracts.TXRequest{Data: []byte("ls\n"), Principal: web("a")}); err != nil {
		t.Fatal(err)
	}
	if err := e.m.SendBreak(ctxb, s.ID, 0, web("a")); code(err) != contracts.ErrInvalid {
		t.Fatal("break unsupported")
	}
	e.m.Resize(ctxb, s.ID, 90, 20)
	bm, err := e.m.AddBookmark(ctxb, s.ID, "HA failover observed here", web("a"))
	if err != nil || bm.SessionID != s.ID || bm.CreatedBy != contracts.SourceWeb {
		t.Fatal(bm, err)
	}
	if _, err := e.m.AddBookmark(ctxb, s.ID, string(make([]byte, 5000)), web("a")); code(err) != contracts.ErrInvalid {
		t.Fatal("long comment")
	}
	if bms, _ := e.m.ListBookmarks(ctxb, s.ID); len(bms) != 1 {
		t.Fatal("bookmarks")
	}
	collect(t, sub, func(f []contracts.Frame) bool { return hasEvent(f, contracts.EvBookmark) != nil })
	ep.end <- errors.New("connection reset")
	got := collect(t, sub, func(f []contracts.Frame) bool { return hasEvent(f, contracts.EvClosed) != nil })
	if ev := hasEvent(got, contracts.EvClosed); ev.Message != "upstream error: connection reset" {
		t.Fatalf("close reason %q", ev.Message)
	}
	eventually(t, "closed upstream", func() bool { ep.mu.Lock(); defer ep.mu.Unlock(); return ep.closed })
	if string(ep.tx) != "ls\n" || ep.cols != 90 {
		t.Fatal("tx/resize")
	}
	// Telnet session closed explicitly.
	ep2 := newNetEP()
	e.m.cfg.NetDial = func(context.Context, contracts.OpenSessionRequest) (backend.Endpoint, error) { return ep2, nil }
	s2, _ := e.m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindTelnet, Target: "198.51.100.7:23"})
	sub2, _ := e.m.Attach(ctxb, s2.ID, web("a"), 0, false)
	if err := e.m.CloseSession(ctxb, s2.ID, web("a")); err != nil {
		t.Fatal(err)
	}
	for range sub2.Frames() {
	}
	if _, err := e.m.Attach(ctxb, s2.ID, web("a"), 0, false); code(err) != contracts.ErrNotFound {
		t.Fatal("attach after close")
	}
	eventually(t, "closed audit", func() bool {
		for _, ev := range e.st.Events("audit") {
			if ev.Type == "session.closed" && ev.SessionID == s2.ID {
				return true
			}
		}
		return false
	})
}

func TestSerialCloseClosesPort(t *testing.T) {
	e := newEnv(t, nil)
	s := e.open(t)
	sess, _ := e.m.Session(s.ID)
	if err := e.m.CloseSession(ctxb, s.ID, web("a")); err != nil {
		t.Fatal(err)
	}
	if info, _ := e.fb.Info(adapter); info.Open {
		t.Fatal("port still open")
	}
	// Operations on a closed session object.
	if err := sess.send(ctxb, contracts.TXRequest{Data: []byte("x")}); code(err) != contracts.ErrUnavailable {
		t.Fatal("send on closed")
	}
	if _, err := sess.attach(ctxb, web("a"), 0, false); code(err) != contracts.ErrUnavailable {
		t.Fatal("attach on closed")
	}
	if err := sess.setTXMode(contracts.TXShared, "", web("a")); code(err) != contracts.ErrUnavailable {
		t.Fatal("mode on closed")
	}
	// Reopen creates a new session.
	s2 := e.open(t)
	if s2.ID == s.ID {
		t.Fatal("reused id")
	}
}

func TestNotFoundAndValidation(t *testing.T) {
	e := newEnv(t, func(c *Config) { c.MaxSessions = 1; c.MaxAttachments = 1 })
	p := web("a")
	id := "nope"
	errs := []error{
		func() error { _, err := e.m.GetSession(ctxb, id); return err }(),
		e.m.CloseSession(ctxb, id, p),
		func() error { _, err := e.m.Attach(ctxb, id, p, 0, false); return err }(),
		e.m.Send(ctxb, id, contracts.TXRequest{}),
		e.m.Resize(ctxb, id, 1, 1),
		e.m.SetTXMode(ctxb, id, contracts.TXShared, "", p),
		func() error { _, err := e.m.AcquireConfigLock(ctxb, id, p, 0); return err }(),
		func() error { _, err := e.m.HeartbeatConfigLock(ctxb, id, p); return err }(),
		e.m.ReleaseConfigLock(ctxb, id, p),
		e.m.ForceReleaseConfigLock(ctxb, id, p),
		func() error { _, err := e.m.ForceTakeoverConfigLock(ctxb, id, p, 0); return err }(),
		e.m.ApplySettings(ctxb, id, contracts.SerialSettings{}, p),
		e.m.SetLines(ctxb, id, contracts.ModemLines{}, p),
		e.m.SendBreak(ctxb, id, 0, p),
		e.m.SetLogging(ctxb, id, true, p),
		func() error { _, err := e.m.AddBookmark(ctxb, id, "", p); return err }(),
		func() error { _, _, err := e.m.PortState(ctxb, id); return err }(),
		func() error { _, err := e.m.Session(id); return err }(),
		func() error { _, err := e.m.SessionRecord(ctxb, id); return err }(),
	}
	for i, err := range errs {
		if code(err) != contracts.ErrNotFound {
			t.Errorf("call %d: want not_found, got %v", i, err)
		}
	}
	bad := []contracts.OpenSessionRequest{
		{Kind: "bogus", Target: "x"},
		{Kind: contracts.KindSerial, Target: adapter, Cols: -1},
		{Kind: contracts.KindSerial, Target: ""},
		{Kind: contracts.KindSSH, Target: "h"}, // no NetDial
	}
	for _, r := range bad {
		if _, err := e.m.OpenSession(ctxb, r); code(err) != contracts.ErrInvalid {
			t.Errorf("%+v: %v", r, err)
		}
	}
	if _, err := e.m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: "missing"}); code(err) != contracts.ErrNotFound {
		t.Fatalf("missing port: %v", err)
	}
	s := e.open(t)
	for _, k := range []contracts.SessionKind{contracts.KindSerial, contracts.KindShell, contracts.KindTelnet} {
		target := "FT000009"
		if k == contracts.KindSerial {
			e.fb.AddPort(target)
		}
		if _, err := e.m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: k, Target: target}); code(err) != contracts.ErrResourceLimit {
			t.Errorf("%s: max sessions: %v", k, err)
		}
	}
	a, _ := e.m.Attach(ctxb, s.ID, p, 0, false)
	if _, err := e.m.Attach(ctxb, s.ID, p, 0, false); code(err) != contracts.ErrResourceLimit {
		t.Fatal("max attachments")
	}
	a.Close()
	for _, st := range []contracts.SerialSettings{
		{Baud: 9600, DataBits: 8, Parity: "x", StopBits: 1, Flow: contracts.FlowNone},
		{Baud: 9600, DataBits: 8, Parity: contracts.ParityNone, StopBits: 3, Flow: contracts.FlowNone},
		{Baud: 9600, DataBits: 8, Parity: contracts.ParityNone, StopBits: 1, Flow: "x"},
		{Baud: 0, DataBits: 8},
	} {
		if validSettings(st) == nil {
			t.Errorf("accepted %+v", st)
		}
	}
	if _, err := (IdentityResolver{}).ResolveAdapter(ctxb, ""); code(err) != contracts.ErrInvalid {
		t.Fatal("identity resolver")
	}
	if sanitize("../a/b") != "_a_b" || sanitize("..") != "unknown" {
		t.Fatalf("sanitize %q", sanitize("../a/b"))
	}
	if principalName(contracts.Principal{}) != "unknown" || principalName(contracts.Principal{Name: "n"}) != "n" {
		t.Fatal("principalName")
	}
	if !isCode(contracts.Errf(contracts.ErrLocked, ""), contracts.ErrLocked) {
		t.Fatal("isCode")
	}
}

func TestNoBackend(t *testing.T) {
	m := New(Config{SweepInterval: time.Millisecond})
	defer m.Shutdown(ctxb)
	for _, k := range []contracts.SessionKind{contracts.KindSerial, contracts.KindShell} {
		if _, err := m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: k, Target: "x"}); code(err) != contracts.ErrUnavailable {
			t.Errorf("%s: %v", k, err)
		}
	}
	time.Sleep(5 * time.Millisecond) // let the sweeper tick
	if m.Shutdown(ctxb) != nil || m.Shutdown(ctxb) != nil {
		t.Fatal("shutdown")
	}
}

type blockingStore struct {
	*store.Memory
	release chan struct{}
}

func (b *blockingStore) AppendEvent(ctx context.Context, ev contracts.Event) error {
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return errors.New("slow")
}

func TestAuditQueueNeverBlocks(t *testing.T) {
	bs := &blockingStore{Memory: store.NewMemory(), release: make(chan struct{})}
	fb := fake.New()
	fb.AddPort(adapter)
	m := New(Config{Backend: fb, Store: bs, AuditQueue: 1, SweepInterval: time.Hour})
	s, _ := m.OpenSession(ctxb, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter})
	done := make(chan struct{})
	go func() {
		for i := 0; i < 20; i++ {
			m.SetTXMode(ctxb, s.ID, contracts.TXReadOnly, "", web("a"))
			m.SetTXMode(ctxb, s.ID, contracts.TXShared, "", web("a"))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("audit blocked session operations")
	}
	if m.AuditDropped() == 0 {
		t.Fatal("expected drops")
	}
	close(bs.release)
	m.Shutdown(ctxb)
}

func TestStateSinkIgnoredAfterClose(t *testing.T) {
	e := newEnv(t, nil)
	s := e.open(t)
	sess, _ := e.m.Session(s.ID)
	e.m.CloseSession(ctxb, s.ID, web("a"))
	sink{sess}.State(contracts.SessionActive)
	if sess.Snapshot().State != contracts.SessionClosed {
		t.Fatal("state changed after close")
	}
	if sess.ID() != s.ID {
		t.Fatal("id")
	}
}
