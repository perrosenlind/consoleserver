package trigger

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func serial(id, target string) contracts.Session {
	return contracts.Session{ID: id, Kind: contracts.KindSerial, Target: target, State: contracts.SessionActive}
}

type harness struct {
	e      *Engine
	b      *fakeBroker
	rec    *recordingAction
	clk    *fakeClock
	cancel context.CancelFunc
	done   chan struct{}
}

func newHarness(t *testing.T, cfg Config, sessions ...contracts.Session) *harness {
	t.Helper()
	h := &harness{b: newFakeBroker(sessions...), rec: newRecorder("record"), clk: newFakeClock()}
	if cfg.Broker == nil {
		cfg.Broker = h.b
	}
	cfg.Clock = h.clk
	cfg.Actions = append(cfg.Actions, h.rec)
	cfg.NoDefaults = true
	if cfg.SyncInterval == 0 {
		cfg.SyncInterval = time.Hour
	}
	e, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.e = e
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	h.done = make(chan struct{})
	go func() { _ = e.Run(ctx); close(h.done) }()
	t.Cleanup(func() {
		cancel()
		<-h.done
	})
	return h
}

func (h *harness) add(t *testing.T, tr Trigger) Trigger {
	t.Helper()
	if tr.Name == "" {
		tr.Name = "t"
	}
	tr.Enabled = true
	tr.Actions = append(tr.Actions, ActionSpec{Type: "record"})
	out, err := h.e.Create(context.Background(), tr)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (h *harness) waitWatching(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		h.e.Sync(context.Background())
		if len(h.e.Watching()) == n {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("watching %v, want %d", h.e.Watching(), n)
}

func rx(seq uint64, s string) contracts.Frame {
	return contracts.Frame{Seq: seq, TS: time.Date(2026, 1, 1, 0, 0, 0, int(seq), time.UTC).UnixNano(), Dir: contracts.DirRX, Data: []byte(s)}
}

func TestConsoleSplitFrameANSI(t *testing.T) {
	h := newHarness(t, Config{}, serial("s1", "adapter-1"))
	h.add(t, Trigger{Condition: Condition{Type: MatchRegex, Pattern: `Kernel panic - (\w+)`}})
	h.waitWatching(t, 1)
	sub := h.b.sub(t, "s1")
	sub.ch <- rx(1, "boot ok\r\nKer")
	sub.ch <- rx(2, "\x1b[1;3")
	sub.ch <- rx(3, "1mnel panic\x1b[0m - not")
	sub.ch <- rx(4, "_syncing\r\n")
	f := h.rec.wait(t)
	if f.Match != "Kernel panic - not_syncing" || f.Groups[0] != "not_syncing" {
		t.Fatalf("match %q groups %v", f.Match, f.Groups)
	}
	if f.Session.SessionID != "s1" || f.Session.AdapterID != "adapter-1" || f.Seq != 4 || f.Source != SourceConsole {
		t.Fatalf("fire context %+v", f)
	}
	if f.Event.Type != "trigger.fired" || f.Event.Data["seq"] != uint64(4) || f.Event.SessionID != "s1" {
		t.Fatalf("event %+v", f.Event)
	}
	if !f.TS.Equal(time.Unix(0, rx(4, "").TS).UTC()) {
		t.Fatalf("ts %v", f.TS)
	}
	h.b.mu.Lock()
	p := h.b.attaches[0]
	h.b.mu.Unlock()
	if p.Source != contracts.SourceTrigger {
		t.Fatalf("attach principal %+v", p)
	}
}

func TestConsoleGapResetsLine(t *testing.T) {
	h := newHarness(t, Config{}, serial("s1", "a"))
	h.add(t, Trigger{Condition: Condition{Type: MatchLiteral, Pattern: "link down"}})
	h.waitWatching(t, 1)
	sub := h.b.sub(t, "s1")
	sub.ch <- rx(1, "link ")
	sub.ch <- contracts.Frame{Seq: 2, Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvGap, Count: 5}}
	sub.ch <- rx(3, "down\n")
	sub.ch <- contracts.Frame{Seq: 4, Dir: contracts.DirEvent} // nil event ignored
	sub.ch <- contracts.Frame{Seq: 5, Dir: contracts.DirTX, Data: []byte("link down\n")}
	h.rec.none(t, 50*time.Millisecond)
	sub.ch <- rx(6, "port1 link down\n")
	if f := h.rec.wait(t); f.Line != "port1 link down" {
		t.Fatalf("line %q", f.Line)
	}
}

func TestConsoleClosedEndsWatcher(t *testing.T) {
	h := newHarness(t, Config{}, serial("s1", "a"))
	h.add(t, Trigger{Condition: Condition{Pattern: "x"}})
	h.waitWatching(t, 1)
	sub := h.b.sub(t, "s1")
	sub.ch <- contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvClosed}}
	select {
	case <-sub.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("subscription not closed after EvClosed")
	}
	// session gone from broker -> no longer watched
	h.b.mu.Lock()
	h.b.sessions = nil
	h.b.mu.Unlock()
	h.waitWatching(t, 0)
}

func TestConsoleFramesChannelClosed(t *testing.T) {
	h := newHarness(t, Config{}, serial("s1", "a"))
	h.add(t, Trigger{Condition: Condition{Pattern: "x"}})
	h.waitWatching(t, 1)
	sub := h.b.sub(t, "s1")
	close(sub.ch)
	select {
	case <-sub.closed:
	case <-time.After(2 * time.Second):
		t.Fatal("not closed")
	}
	// a later sync re-attaches (stream ended but session still active)
	deadline := time.Now().Add(2 * time.Second)
	for {
		h.e.Sync(context.Background())
		h.b.mu.Lock()
		cur := h.b.subs["s1"]
		h.b.mu.Unlock()
		if cur != sub {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("not re-attached")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func TestCooldownFakeClock(t *testing.T) {
	h := newHarness(t, Config{}, serial("s1", "a"))
	tr := h.add(t, Trigger{Condition: Condition{Pattern: "ERR"}, Limits: Limits{Cooldown: contracts.Duration(time.Minute)}})
	h.waitWatching(t, 1)
	sub := h.b.sub(t, "s1")
	sub.ch <- rx(1, "ERR 1\n")
	h.rec.wait(t)
	sub.ch <- rx(2, "ERR 2\n")
	h.rec.none(t, 50*time.Millisecond)
	h.clk.Advance(61 * time.Second)
	sub.ch <- rx(3, "ERR 3\n")
	if f := h.rec.wait(t); f.Line != "ERR 3" {
		t.Fatalf("line %q", f.Line)
	}
	v, _ := h.e.Get(tr.ID)
	if v.Stats.Matches != 3 || v.Stats.Fired != 2 || v.Stats.Suppressed != 1 || v.Stats.LastFired.IsZero() {
		t.Fatalf("stats %+v", v.Stats)
	}
}

func TestCooldownPerSession(t *testing.T) {
	h := newHarness(t, Config{}, serial("s1", "a"), serial("s2", "b"))
	h.add(t, Trigger{Condition: Condition{Pattern: "ERR"}, Limits: Limits{Cooldown: contracts.Duration(time.Minute)}})
	h.waitWatching(t, 2)
	h.b.sub(t, "s1").ch <- rx(1, "ERR\n")
	h.rec.wait(t)
	h.b.sub(t, "s2").ch <- rx(1, "ERR\n")
	if f := h.rec.wait(t); f.Session.SessionID != "s2" {
		t.Fatal("cooldown must be per session")
	}
}

func TestScopeFiltersSessions(t *testing.T) {
	h := newHarness(t, Config{Resolver: fakeResolver{info: SessionInfo{AdapterID: "ad", DeviceID: "FGT-1", Vendor: "fortinet", Groups: []string{"lab"}}}},
		serial("s1", "a"))
	h.add(t, Trigger{Condition: Condition{Pattern: "X"}, Scope: Scope{Vendors: []string{"cisco"}}})
	h.add(t, Trigger{Name: "lab", Condition: Condition{Pattern: "X"}, Scope: Scope{Groups: []string{"lab"}, DeviceIDs: []string{"FGT-*"}}})
	h.waitWatching(t, 1)
	h.b.sub(t, "s1").ch <- rx(1, "X\n")
	f := h.rec.wait(t)
	if f.Trigger.Name != "lab" || f.Session.DeviceID != "FGT-1" || f.Session.SessionID != "s1" {
		t.Fatalf("fire %+v", f.Session)
	}
	h.rec.none(t, 50*time.Millisecond)
}

func TestMultiLineWindow(t *testing.T) {
	h := newHarness(t, Config{}, serial("s1", "a"))
	h.add(t, Trigger{Condition: Condition{Type: MatchRegex, Pattern: `(?s)Call Trace:.*\bRIP\b`, WindowLines: 3}})
	h.waitWatching(t, 1)
	sub := h.b.sub(t, "s1")
	sub.ch <- rx(1, "Call Trace:\n foo+0x1\n RIP: 0010\n")
	f := h.rec.wait(t)
	if !strings.Contains(f.Line, "Call Trace:\n foo+0x1\n RIP") {
		t.Fatalf("window line %q", f.Line)
	}
	// following lines don't re-fire the same occurrence
	sub.ch <- rx(2, "next\nmore\n")
	h.rec.none(t, 50*time.Millisecond)
	// out of window (4 lines apart) does not match
	sub.ch <- rx(3, "Call Trace:\na\nb\nc RIP\n")
	h.rec.none(t, 50*time.Millisecond)
}

func TestVendorPatterns(t *testing.T) {
	vendors := fakeVendors{"fortinet": {
		{Vendor: "fortinet", Category: CategoryHAFailover, Name: "fgcp", Regex: `HA member \S+ became primary`},
		{Vendor: "fortinet", Category: CategoryHAFailover, Name: "bad", Regex: `(`},
	}}
	h := newHarness(t, Config{Vendors: vendors, Resolver: fakeResolver{info: SessionInfo{Vendor: "fortinet"}}}, serial("s1", "a"))
	h.add(t, Trigger{Condition: Condition{Type: MatchLiteral, Pattern: "neutral-ha", VendorCategory: CategoryHAFailover}})
	h.waitWatching(t, 1)
	sub := h.b.sub(t, "s1")
	sub.ch <- rx(1, "HA member FGT-B became primary\n")
	if f := h.rec.wait(t); f.Match != "HA member FGT-B became primary" {
		t.Fatalf("vendor match %q", f.Match)
	}
	h.e.ReloadVendorPatterns()
	sub.ch <- rx(2, "neutral-ha\n")
	h.rec.wait(t)
	if got := h.e.vendorMatchers("", CategoryHAFailover); got != nil {
		t.Fatal("no vendor -> nil")
	}
}

func TestSyslogTriggers(t *testing.T) {
	src := &fakeSyslog{ch: make(chan SyslogMessage, 8)}
	hosts := fakeHosts{"192.0.2.10": {DeviceID: "SW-1", Vendor: "cisco", SessionID: "leak", AdapterID: "leak"}}
	h := newHarness(t, Config{Syslog: src, Hosts: hosts, Vendors: fakeVendors{"cisco": {{Category: CategoryLinkDown, Regex: `%LINK-3-UPDOWN`}}}})
	h.add(t, Trigger{Sources: []SourceKind{SourceSyslog}, Condition: Condition{Type: MatchRegex, Pattern: `link (\S+) down`, VendorCategory: CategoryLinkDown},
		Scope: Scope{SyslogHosts: []string{"192.0.2.*"}, MaxSyslogSeverity: intp(4)}})
	ts := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	src.ch <- SyslogMessage{TS: ts, Host: "198.51.100.1", Severity: 3, Msg: "link ge0 down"} // host out of scope
	src.ch <- SyslogMessage{TS: ts, Host: "192.0.2.10", Severity: 6, Msg: "link ge0 down"}   // too low severity
	src.ch <- SyslogMessage{TS: ts, Host: "192.0.2.10", Severity: 3, App: "ifmgr", Msg: "link \x1b[1mge1\x1b[0m down"}
	f := h.rec.wait(t)
	if f.Source != SourceSyslog || f.Groups[0] != "ge1" || f.Syslog.Host != "192.0.2.10" || !f.TS.Equal(ts) {
		t.Fatalf("syslog fire %+v", f)
	}
	if f.Session.DeviceID != "SW-1" || f.Session.SessionID != "" || f.Session.AdapterID != "" {
		t.Fatalf("host resolution %+v", f.Session)
	}
	if f.Event.Data["syslog_host"] != "192.0.2.10" || f.Event.Data["syslog_app"] != "ifmgr" {
		t.Fatalf("event data %+v", f.Event.Data)
	}
	// vendor pattern via host resolution, raw fallback when Msg empty
	src.ch <- SyslogMessage{Host: "192.0.2.10", Severity: 3, Raw: "<187>%LINK-3-UPDOWN: Interface Gi0/1"}
	if f := h.rec.wait(t); f.Match != "%LINK-3-UPDOWN" || f.TS.IsZero() {
		t.Fatalf("vendor syslog %+v", f)
	}
	h.rec.none(t, 50*time.Millisecond)
}

func TestSyslogSourceErrorRetries(t *testing.T) {
	src := &fakeSyslog{err: errors.New("down")}
	h := newHarness(t, Config{Syslog: src, Broker: nil})
	_ = h // loop must exit on cancel despite error/backoff
}

func TestEvalSyslogNoTriggers(t *testing.T) {
	e, _ := New(context.Background(), Config{NoDefaults: true})
	e.EvalSyslog(context.Background(), SyslogMessage{Msg: "x"}) // no-op
}

func TestActionQueueFullDrops(t *testing.T) {
	block := make(chan struct{})
	slow := &blockingAction{block: block, started: make(chan struct{})}
	clk := newFakeClock()
	e, err := New(context.Background(), Config{Clock: clk, NoDefaults: true, Actions: []Action{slow}, ActionQueue: 1, ActionWorkers: 1})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := e.Create(context.Background(), Trigger{Name: "x", Enabled: true, Condition: Condition{Pattern: "x"}, Actions: []ActionSpec{{Type: "slow"}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = e.Run(ctx); close(done) }()
	info := SessionInfo{SessionID: "s"}
	win := newWindow(1)
	e.evalLine(info, "x", win, time.Time{}, 0) // taken by worker (blocks)
	<-slow.started
	e.evalLine(info, "x", win, time.Time{}, 0) // queued
	start := time.Now()
	for i := 0; i < 10; i++ {
		e.evalLine(info, "x", win, time.Time{}, 0) // dropped, must not block
	}
	if time.Since(start) > time.Second {
		t.Fatal("evalLine blocked on full queue")
	}
	if e.DroppedFires() != 10 {
		t.Fatalf("dropped = %d", e.DroppedFires())
	}
	close(block)
	cancel()
	<-done
	v, _ := e.Get(tr.ID)
	if v.Stats.Fired != 12 {
		t.Fatalf("fired %d", v.Stats.Fired)
	}
}

type blockingAction struct {
	block   chan struct{}
	started chan struct{}
	once    bool
}

func (b *blockingAction) Type() string { return "slow" }
func (b *blockingAction) Execute(ctx context.Context, f *Fire, p map[string]any) error {
	if !b.once {
		b.once = true
		close(b.started)
	}
	select {
	case <-b.block:
	case <-ctx.Done():
	}
	return nil
}

func TestActionErrorsCounted(t *testing.T) {
	h := newHarness(t, Config{}, serial("s1", "a"))
	h.rec.err = errors.New("boom")
	tr := h.add(t, Trigger{Condition: Condition{Pattern: "x"}})
	h.waitWatching(t, 1)
	h.b.sub(t, "s1").ch <- rx(1, "x\n")
	h.rec.wait(t)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if v, _ := h.e.Get(tr.ID); v.Stats.ActionErrs == 1 {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("action error not counted")
}

func TestCRUDAndPersistence(t *testing.T) {
	ctx := context.Background()
	p := &memPersister{}
	clk := newFakeClock()
	e, err := New(ctx, Config{Store: p, Clock: clk, Actions: []Action{EventAction{}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(e.List()) != len(DefaultTriggers()) {
		t.Fatal("defaults expected for empty store")
	}
	tr, err := e.Create(ctx, Trigger{Name: "B", Enabled: true, Builtin: true, Condition: Condition{Pattern: "x"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tr.ID, "trg_") || tr.Builtin || tr.CreatedAt != clk.Now() {
		t.Fatalf("create %+v", tr)
	}
	if _, ok := p.m[tr.ID]; !ok {
		t.Fatal("not persisted")
	}
	if _, err := e.Create(ctx, Trigger{Name: ""}); !isCode(err, contracts.ErrInvalid) {
		t.Fatalf("invalid create: %v", err)
	}
	clk.Advance(time.Minute)
	tr.Name = "B2"
	up, err := e.Update(ctx, tr.ID, tr)
	if err != nil || up.Name != "B2" || up.UpdatedAt != clk.Now() || up.CreatedAt != tr.CreatedAt {
		t.Fatalf("update %+v %v", up, err)
	}
	if _, err := e.Update(ctx, "nope", tr); !isCode(err, contracts.ErrNotFound) {
		t.Fatal("update missing")
	}
	if _, err := e.Update(ctx, tr.ID, Trigger{}); !isCode(err, contracts.ErrInvalid) {
		t.Fatal("update invalid")
	}
	off, err := e.SetEnabled(ctx, tr.ID, false)
	if err != nil || off.Enabled {
		t.Fatal("disable")
	}
	if _, err := e.SetEnabled(ctx, "nope", true); err == nil {
		t.Fatal("enable missing")
	}
	if _, err := e.Get("nope"); !isCode(err, contracts.ErrNotFound) {
		t.Fatal("get missing")
	}
	list := e.List()
	for i := 1; i < len(list); i++ {
		if list[i-1].Name > list[i].Name {
			t.Fatal("list not sorted")
		}
	}
	// persisted triggers reload (defaults not re-added)
	e2, err := New(ctx, Config{Store: p, Actions: []Action{EventAction{}}})
	if err != nil || len(e2.List()) != 1 {
		t.Fatalf("reload: %v %d", err, len(e2.List()))
	}
	// store errors propagate
	p.err = errors.New("disk")
	if _, err := e.Create(ctx, Trigger{Name: "c", Condition: Condition{Pattern: "x"}}); err == nil {
		t.Fatal("save error")
	}
	if _, err := e.Update(ctx, tr.ID, tr); err == nil {
		t.Fatal("update save error")
	}
	if err := e.Delete(ctx, tr.ID); err == nil {
		t.Fatal("delete error")
	}
	p.err = nil
	if err := e.Delete(ctx, tr.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.Delete(ctx, tr.ID); !isCode(err, contracts.ErrNotFound) {
		t.Fatal("double delete")
	}
	p.loadErr = errors.New("corrupt")
	if _, err := New(ctx, Config{Store: p}); err == nil {
		t.Fatal("load error")
	}
}

func TestInvalidPersistedTriggerSkipped(t *testing.T) {
	p := &memPersister{m: map[string]Trigger{"bad": {ID: "bad", Name: "x", Condition: Condition{Type: MatchRegex, Pattern: "("}},
		"ok": {ID: "ok", Name: "ok", Condition: Condition{Pattern: "y"}}}}
	e, err := New(context.Background(), Config{Store: p})
	if err != nil || len(e.List()) != 1 || e.List()[0].ID != "ok" || e.List()[0].CreatedAt.IsZero() {
		t.Fatalf("%v %+v", err, e.List())
	}
}

func TestMaxTriggers(t *testing.T) {
	e, _ := New(context.Background(), Config{NoDefaults: true})
	for i := 0; i < MaxTriggers; i++ {
		if _, err := e.Create(context.Background(), Trigger{Name: "t", Condition: Condition{Pattern: "x"}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Create(context.Background(), Trigger{Name: "t", Condition: Condition{Pattern: "x"}}); !isCode(err, contracts.ErrResourceLimit) {
		t.Fatalf("limit: %v", err)
	}
}

func TestEngineTest(t *testing.T) {
	e, _ := New(context.Background(), Config{NoDefaults: true})
	res, err := e.Test(Trigger{Condition: Condition{Type: MatchRegex, Pattern: `port (\d+) down`}}, "port 1 down\r\nok\n\x1b[31mport 2 down")
	if err != nil || len(res) != 2 || res[1].Groups[0] != "2" || res[0].Line != "port 1 down" {
		t.Fatalf("%v %+v", err, res)
	}
	res, _ = e.Test(Trigger{Condition: Condition{Type: MatchRegex, Pattern: `(?s)A\nB`, WindowLines: 2}}, "A\nB\nC\n")
	if len(res) != 1 || res[0].Match != "A\nB" {
		t.Fatalf("window test %+v", res)
	}
	if _, err := e.Test(Trigger{}, "x"); !isCode(err, contracts.ErrInvalid) {
		t.Fatal("invalid")
	}
	if _, err := e.Test(Trigger{Condition: Condition{Pattern: "x"}}, strings.Repeat("x", 257<<10)); !isCode(err, contracts.ErrInvalid) {
		t.Fatal("too long")
	}
	res, _ = e.Test(Trigger{Condition: Condition{Pattern: "x"}}, strings.Repeat("x\n", 200))
	if len(res) != 100 {
		t.Fatalf("results capped at 100, got %d", len(res))
	}
}

func TestSyncLimitsAndErrors(t *testing.T) {
	h := newHarness(t, Config{MaxSessions: 1}, serial("s1", "a"), serial("s2", "b"),
		contracts.Session{ID: "closed", State: contracts.SessionClosed})
	// no console triggers -> no attach
	h.e.Sync(context.Background())
	if len(h.e.Watching()) != 0 {
		t.Fatal("should not attach without console triggers")
	}
	h.add(t, Trigger{Condition: Condition{Pattern: "x"}})
	h.waitWatching(t, 1) // limited to 1
	if h.e.Watching()[0] != "s1" {
		t.Fatalf("watching %v", h.e.Watching())
	}
	// list error keeps state
	h.b.mu.Lock()
	h.b.listErr = errors.New("broker down")
	h.b.mu.Unlock()
	h.e.Sync(context.Background())
	if len(h.e.Watching()) != 1 {
		t.Fatal("list error must not detach")
	}
	h.b.mu.Lock()
	h.b.listErr = nil
	h.b.mu.Unlock()
	// disabling all console triggers detaches
	for _, v := range h.e.List() {
		if _, err := h.e.SetEnabled(context.Background(), v.ID, false); err != nil {
			t.Fatal(err)
		}
	}
	h.waitWatching(t, 0)
}

func TestAttachError(t *testing.T) {
	h := newHarness(t, Config{}, serial("s1", "a"))
	h.b.mu.Lock()
	h.b.attachErr = errors.New("nope")
	h.b.mu.Unlock()
	h.add(t, Trigger{Condition: Condition{Pattern: "x"}})
	// A concurrent sync may briefly hold a placeholder while attaching;
	// once attaches have failed nothing may remain tracked.
	h.waitWatching(t, 0)
	h.b.mu.Lock()
	n := len(h.b.attaches)
	h.b.mu.Unlock()
	if n != 0 {
		t.Fatal("no successful attach expected")
	}
}

func TestWatchSession(t *testing.T) {
	e, _ := New(context.Background(), Config{NoDefaults: true})
	if err := e.WatchSession(context.Background(), serial("s", "a")); !errors.Is(err, ErrNoSession) {
		t.Fatal("no broker")
	}
	h := newHarness(t, Config{}, serial("s1", "a"))
	if err := h.e.WatchSession(context.Background(), serial("s9", "z")); err != nil {
		t.Fatal(err)
	}
	if err := h.e.WatchSession(context.Background(), serial("s9", "z")); err != nil {
		t.Fatal("idempotent watch")
	}
	h.b.sub(t, "s9")
}

func TestResolveDefault(t *testing.T) {
	e, _ := New(context.Background(), Config{NoDefaults: true})
	if got := e.resolve(context.Background(), contracts.Session{ID: "x", Kind: contracts.KindSSH, Target: "prof"}); got.AdapterID != "" {
		t.Fatal("non-serial has no adapter")
	}
	if got := e.resolve(context.Background(), serial("x", "ad")); got.AdapterID != "ad" || got.SessionID != "x" {
		t.Fatal("serial adapter")
	}
}

func TestActionTypesAndTruncate(t *testing.T) {
	e, _ := New(context.Background(), Config{NoDefaults: true, Actions: []Action{EventAction{}, MacroAction{}}})
	if got := e.ActionTypes(); strings.Join(got, ",") != "create_event,run_macro" {
		t.Fatal(got)
	}
	if truncate("abc", 2) != "ab…" || truncate("ab", 2) != "ab" {
		t.Fatal("truncate")
	}
}

func TestWindowJoined(t *testing.T) {
	w := newWindow(0)
	w.push("a")
	w.push("b")
	if s, start := w.joined(5); s != "b" || start != 0 {
		t.Fatalf("%q %d", s, start)
	}
	w = newWindow(3)
	for _, l := range []string{"1", "2", "3", "4"} {
		w.push(l)
	}
	if s, start := w.joined(3); s != "2\n3\n4" || start != 4 {
		t.Fatalf("%q %d", s, start)
	}
	if s, _ := w.joined(2); s != "3\n4" {
		t.Fatal(s)
	}
}

func isCode(err error, code contracts.ErrorCode) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == code
}
