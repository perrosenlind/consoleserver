package trigger

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func testFire() *Fire {
	return &Fire{
		Trigger: Trigger{ID: "trg_1", Name: "panic", Severity: "critical"},
		Source:  SourceConsole, TS: time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC),
		Line: "Kernel panic - x", Match: "Kernel panic", Groups: []string{"x"},
		Session: SessionInfo{SessionID: "s1", AdapterID: "a1", DeviceID: "d1", Vendor: "v"},
		Event:   contracts.Event{Severity: "critical", Category: "trigger", Type: "trigger.fired", Message: "panic: Kernel panic - x"},
	}
}

func TestFireVarsAndPrincipal(t *testing.T) {
	f := testFire()
	f.Syslog = &SyslogMessage{Host: "192.0.2.1", App: "kernel", Severity: 2}
	v := f.Vars()
	if v["group1"] != "x" || v["session_id"] != "s1" || v["syslog_host"] != "192.0.2.1" || v["trigger_id"] != "trg_1" {
		t.Fatalf("vars %+v", v)
	}
	p := f.Principal()
	if p.Source != contracts.SourceTrigger || p.Name != "trigger:trg_1" {
		t.Fatalf("principal %+v", p)
	}
}

func TestExpand(t *testing.T) {
	f := testFire()
	tests := map[string]string{
		"plain":                      "plain",
		"on ${session_id}":           "on s1",
		"${match}/${group1}":         "Kernel panic/x",
		"${unknown}!":                "!",
		"open ${session_id":          "open ${session_id",
		"${trigger_name} ${missing}": "panic ",
	}
	for in, want := range tests {
		if got := expand(in, f); got != want {
			t.Errorf("expand(%q) = %q want %q", in, got, want)
		}
	}
}

func TestParamDuration(t *testing.T) {
	tests := []struct {
		v       any
		want    time.Duration
		wantErr bool
	}{
		{nil, 5 * time.Second, false},
		{"30s", 30 * time.Second, false},
		{float64(2), 2 * time.Second, false},
		{3, 3 * time.Second, false},
		{time.Minute, time.Minute, false},
		{"bogus", 0, true},
		{true, 0, true},
		{"-1s", 0, true},
		{"2h", 0, true},
	}
	for _, tc := range tests {
		p := map[string]any{}
		if tc.v != nil {
			p["d"] = tc.v
		}
		got, err := paramDuration(p, "d", 5*time.Second, time.Hour)
		if (err != nil) != tc.wantErr || (!tc.wantErr && got != tc.want) {
			t.Errorf("%v: got %v %v", tc.v, got, err)
		}
	}
	if paramString(map[string]any{"a": 1}, "a") != "" {
		t.Fatal("non-string param")
	}
}

func TestEventAction(t *testing.T) {
	store := events.NewMemStore(events.Options{})
	a := EventAction{Pub: store}
	f := testFire()
	if err := a.Execute(context.Background(), f, map[string]any{"message": "panic on ${session_id}", "severity": "error"}); err != nil {
		t.Fatal(err)
	}
	if f.Event.ID == "" || f.Event.Message != "panic on s1" || f.Event.Severity != "error" {
		t.Fatalf("event %+v", f.Event)
	}
	page, _ := store.Query(context.Background(), events.Query{})
	if len(page.Items) != 1 || page.Items[0].Category != "trigger" {
		t.Fatal("not published")
	}
	f.Event.Type = ""
	if err := a.Execute(context.Background(), f, nil); err == nil {
		t.Fatal("publish error expected")
	}
	if a.Validate(map[string]any{"severity": "nope"}) == nil || a.Validate(nil) != nil {
		t.Fatal("validate")
	}
	if a.Type() != "create_event" {
		t.Fatal("type")
	}
}

func TestBookmarkAction(t *testing.T) {
	b := newFakeBroker(serial("s1", "a1"))
	a := BookmarkAction{Broker: b}
	if err := a.Execute(context.Background(), testFire(), nil); err != nil {
		t.Fatal(err)
	}
	if err := a.Execute(context.Background(), testFire(), map[string]any{"comment": "HA failover observed here on ${device_id}"}); err != nil {
		t.Fatal(err)
	}
	f := testFire()
	f.Session.SessionID = ""
	if err := a.Execute(context.Background(), f, nil); err != nil {
		t.Fatal("syslog fire must be a no-op")
	}
	bms, _ := b.snapshot()
	if len(bms) != 2 || bms[0] != "s1|trigger panic: Kernel panic|TRIGGER" || bms[1] != "s1|HA failover observed here on d1|TRIGGER" {
		t.Fatalf("bookmarks %q", bms)
	}
	if a.Type() != "create_bookmark" {
		t.Fatal("type")
	}
}

type fakeNotifier struct {
	mu   sync.Mutex
	got  []string
	fail error
}

func (n *fakeNotifier) Notify(_ context.Context, target string, ev contracts.Event) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.got = append(n.got, target+"|"+ev.Type)
	return n.fail
}

func TestNotifyAction(t *testing.T) {
	n := &fakeNotifier{}
	for _, kind := range []string{"webhook", "ntfy"} {
		a := NotifyAction{Kind: kind, Notifier: n}
		if a.Type() != kind || a.Validate(nil) == nil || a.Validate(map[string]any{"target": "t"}) != nil {
			t.Fatal("type/validate")
		}
		if err := a.Execute(context.Background(), testFire(), map[string]any{"target": "ntg_1"}); err != nil {
			t.Fatal(err)
		}
	}
	if len(n.got) != 2 || n.got[0] != "ntg_1|trigger.fired" {
		t.Fatalf("%q", n.got)
	}
	n.fail = errors.New("x")
	if err := (NotifyAction{Kind: "ntfy", Notifier: n}).Execute(context.Background(), testFire(), nil); err == nil {
		t.Fatal("error propagation")
	}
}

func TestLoggingAction(t *testing.T) {
	b := newFakeBroker(serial("s1", "a1"), serial("s2", "a2"))
	clk := newFakeClock()
	a := &LoggingAction{Broker: b, Clock: clk}
	ctx := context.Background()
	f := testFire()
	f.TS = clk.Now()
	if err := a.Execute(ctx, f, map[string]any{"duration": "1m"}); err != nil {
		t.Fatal(err)
	}
	if !b.logging["s1"] || len(a.Holds()) != 1 {
		t.Fatal("logging not enabled")
	}
	// re-fire extends the window
	clk.Advance(30 * time.Second)
	f.TS = clk.Now()
	if err := a.Execute(ctx, f, map[string]any{"duration": "1m"}); err != nil {
		t.Fatal(err)
	}
	// an earlier `until` does not shorten it
	f2 := *f
	f2.TS = clk.Now().Add(-time.Hour)
	if err := a.Execute(ctx, &f2, map[string]any{"duration": "1m"}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(45 * time.Second) // 75s after first: original window would have ended
	if !b.logging["s1"] {
		t.Fatal("extended window ended early")
	}
	clk.Advance(time.Minute)
	if b.logging["s1"] || len(a.Holds()) != 0 {
		t.Fatal("logging not released")
	}
	_, calls := b.snapshot()
	if len(calls) != 2 || !calls[0] || calls[1] {
		t.Fatalf("SetLogging calls %v", calls)
	}
	// already logging (operator) -> untouched
	b.logging["s2"] = true
	f.Session.SessionID = "s2"
	if err := a.Execute(ctx, f, nil); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Hour)
	if !b.logging["s2"] {
		t.Fatal("must not disable operator logging")
	}
	// errors
	f.Session.SessionID = "missing"
	if err := a.Execute(ctx, f, nil); err == nil {
		t.Fatal("unknown session")
	}
	if err := a.Execute(ctx, f, map[string]any{"duration": "48h"}); err == nil {
		t.Fatal("duration bound")
	}
	f.Session.SessionID = ""
	if err := a.Execute(ctx, f, nil); err != nil {
		t.Fatal("no session is no-op")
	}
	if a.Validate(map[string]any{"duration": "x"}) == nil || a.Type() != "start_logging" {
		t.Fatal("validate/type")
	}
}

func TestLoggingActionHoldLimit(t *testing.T) {
	b := newFakeBroker()
	clk := newFakeClock()
	a := &LoggingAction{Broker: b, Clock: clk, active: map[string]*logHold{}}
	for i := 0; i < maxLogHolds; i++ {
		a.active[string(rune(i+1000))] = &logHold{until: clk.Now(), stop: func() bool { return true }}
	}
	if err := a.hold(context.Background(), "new", clk.Now(), contracts.Principal{}); !isCode(err, contracts.ErrResourceLimit) {
		t.Fatalf("limit: %v", err)
	}
	// nil clock -> real clock path
	a2 := &LoggingAction{Broker: newFakeBroker(serial("x", "y"))}
	if err := a2.hold(context.Background(), "x", time.Now().Add(time.Hour), contracts.Principal{}); err != nil {
		t.Fatal(err)
	}
	for _, h := range a2.active {
		h.stop()
	}
}

type fakePcap struct {
	req PcapRequest
	err error
}

func (p *fakePcap) StartPcap(_ context.Context, r PcapRequest) (string, error) {
	p.req = r
	return "cap1", p.err
}

func TestPcapAction(t *testing.T) {
	pc := &fakePcap{}
	store := events.NewMemStore(events.Options{})
	a := PcapAction{Starter: pc, Pub: store}
	f := testFire()
	err := a.Execute(context.Background(), f, map[string]any{"interface": "eth1", "filter": "port 514", "pre": "30s", "post": "2m", "max_bytes": float64(1 << 20)})
	if err != nil {
		t.Fatal(err)
	}
	r := pc.req
	if r.Interface != "eth1" || r.Filter != "port 514" || r.Pre != 30*time.Second || r.Post != 2*time.Minute ||
		r.MaxBytes != 1<<20 || r.TriggerID != "trg_1" || !r.TS.Equal(f.TS) || r.Principal.Source != contracts.SourceTrigger {
		t.Fatalf("req %+v", r)
	}
	page, _ := store.Query(context.Background(), events.Query{})
	if len(page.Items) != 1 || page.Items[0].Data["capture_id"] != "cap1" {
		t.Fatal("pcap event")
	}
	// defaults
	if err := a.Execute(context.Background(), f, map[string]any{"interface": "eth1"}); err != nil || pc.req.Pre != time.Minute || pc.req.Post != 5*time.Minute {
		t.Fatal("defaults")
	}
	for _, p := range []map[string]any{{"interface": "e", "pre": "2h"}, {"interface": "e", "post": "x"}} {
		if a.Execute(context.Background(), f, p) == nil || a.Validate(p) == nil {
			t.Fatalf("bad params accepted: %v", p)
		}
	}
	if a.Validate(map[string]any{}) == nil || a.Validate(map[string]any{"interface": "e"}) != nil {
		t.Fatal("validate")
	}
	pc.err = errors.New("quota")
	if err := (PcapAction{Starter: pc}).Execute(context.Background(), f, map[string]any{"interface": "e"}); err == nil {
		t.Fatal("error")
	}
	if a.Type() != "start_pcap" {
		t.Fatal("type")
	}
}

type fakeMacro struct {
	id, session string
	vars        map[string]string
	err         error
}

func (m *fakeMacro) RunMacro(_ context.Context, id, session string, vars map[string]string, _ contracts.Principal) (string, error) {
	m.id, m.session, m.vars = id, session, vars
	return "r1", m.err
}

func TestMacroAction(t *testing.T) {
	m := &fakeMacro{}
	a := MacroAction{Runner: m}
	if err := a.Execute(context.Background(), testFire(), map[string]any{"macro_id": "m1", "vars": map[string]any{"why": "${match}"}}); err != nil {
		t.Fatal(err)
	}
	if m.id != "m1" || m.session != "s1" || m.vars["why"] != "Kernel panic" || m.vars["device_id"] != "d1" {
		t.Fatalf("%+v", m)
	}
	f := testFire()
	f.Session.SessionID = ""
	if err := a.Execute(context.Background(), f, map[string]any{"macro_id": "m1"}); err == nil {
		t.Fatal("no session")
	}
	if err := a.Execute(context.Background(), f, map[string]any{"macro_id": "m1", "session_id": "s7"}); err != nil || m.session != "s7" {
		t.Fatal("explicit session")
	}
	if a.Validate(nil) == nil || a.Type() != "run_macro" {
		t.Fatal("validate/type")
	}
}

type fakeFlow struct {
	req WorkflowRunRequest
}

func (w *fakeFlow) RunWorkflow(_ context.Context, r WorkflowRunRequest) (string, error) {
	w.req = r
	return "w1", nil
}

func TestWorkflowAction(t *testing.T) {
	w := &fakeFlow{}
	a := WorkflowAction{Runner: w}
	if err := a.Execute(context.Background(), testFire(), map[string]any{"workflow_id": "wf", "inputs": map[string]any{"dev": "${device_id}", "n": float64(3)}}); err != nil {
		t.Fatal(err)
	}
	if w.req.WorkflowID != "wf" || w.req.Inputs["dev"] != "d1" || w.req.Inputs["n"] != float64(3) || w.req.Trigger["line"] != "Kernel panic - x" {
		t.Fatalf("%+v", w.req)
	}
	if a.Validate(nil) == nil || a.Type() != "run_workflow" {
		t.Fatal("validate/type")
	}
}

type fakeExporter struct {
	mu  sync.Mutex
	req []ExportRequest
	err error
}

func (x *fakeExporter) ExportLog(_ context.Context, r ExportRequest) (string, error) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.req = append(x.req, r)
	return "exports/" + r.Name + ".txt", x.err
}

func TestIncidentAction(t *testing.T) {
	b := newFakeBroker(serial("s1", "a1"))
	clk := newFakeClock()
	store := events.NewMemStore(events.Options{})
	exp := &fakeExporter{}
	logging := &LoggingAction{Broker: b, Clock: clk}
	a := &IncidentAction{Logging: logging, Bookmark: b, Exporter: exp, Pub: store, Clock: clk}
	f := testFire()
	f.TS = clk.Now()
	if err := a.Execute(context.Background(), f, map[string]any{"pre": "60s", "post": "5m", "format": "raw"}); err != nil {
		t.Fatal(err)
	}
	if !b.logging["s1"] {
		t.Fatal("post-window logging not enabled")
	}
	bms, _ := b.snapshot()
	if len(bms) != 1 || !strings.HasPrefix(bms[0], "s1|incident: panic") {
		t.Fatalf("bookmark %q", bms)
	}
	page, _ := store.Query(context.Background(), events.Query{})
	inc := page.Items[0]
	if inc.Type != "trigger.incident" || inc.Data["pre_logged"] != false || inc.Data["bookmark_id"] != "bm1" ||
		inc.Data["from"] != f.TS.Add(-time.Minute).Format(time.RFC3339Nano) || inc.Data["to"] != f.TS.Add(5*time.Minute).Format(time.RFC3339Nano) {
		t.Fatalf("incident %+v", inc.Data)
	}
	if len(exp.req) != 0 {
		t.Fatal("export must wait for the post window")
	}
	clk.Advance(5 * time.Minute)
	if len(exp.req) != 1 || exp.req[0].Format != "raw" || !exp.req[0].From.Equal(f.TS.Add(-time.Minute)) || exp.req[0].SessionID != "s1" {
		t.Fatalf("export %+v", exp.req)
	}
	if b.logging["s1"] {
		t.Fatal("logging should end with post window")
	}
	page, _ = store.Query(context.Background(), events.Query{Filter: events.Filter{Types: []string{"trigger.incident.*"}}})
	if len(page.Items) != 1 || page.Items[0].Type != "trigger.incident.exported" || page.Items[0].Data["incident_event_id"] != inc.ID {
		t.Fatalf("exported event %+v", page.Items)
	}
	// export failure -> failure event; pre_logged true when already logging
	exp.err = errors.New("disk full")
	b.logging["s1"] = true
	if err := a.Execute(context.Background(), f, nil); err != nil {
		t.Fatal(err)
	}
	clk.Advance(10 * time.Minute)
	page, _ = store.Query(context.Background(), events.Query{Filter: events.Filter{Types: []string{"trigger.incident.export_failed"}}})
	if len(page.Items) != 1 {
		t.Fatal("export failure event")
	}
	page, _ = store.Query(context.Background(), events.Query{Desc: true, Filter: events.Filter{Types: []string{"trigger.incident"}}})
	if page.Items[0].Data["pre_logged"] != true {
		t.Fatal("pre_logged")
	}
	// export disabled
	n := len(exp.req)
	if err := a.Execute(context.Background(), f, map[string]any{"export": "false"}); err != nil {
		t.Fatal(err)
	}
	if err := a.Execute(context.Background(), f, map[string]any{"export": false}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Hour)
	if len(exp.req) != n {
		t.Fatal("export=false must not export")
	}
}

func TestIncidentActionErrors(t *testing.T) {
	store := events.NewMemStore(events.Options{})
	a := &IncidentAction{Pub: store}
	f := testFire()
	f.Session.SessionID = ""
	if a.Execute(context.Background(), f, nil) == nil {
		t.Fatal("requires session")
	}
	f = testFire()
	for _, p := range []map[string]any{{"pre": "2h"}, {"post": "2h"}} {
		if a.Execute(context.Background(), f, p) == nil || a.Validate(p) == nil {
			t.Fatalf("bounds %v", p)
		}
	}
	if a.Validate(map[string]any{"format": "pdf"}) == nil || a.Validate(map[string]any{"format": "csl"}) != nil {
		t.Fatal("format validate")
	}
	// minimal config (no logging/bookmark/exporter, real clock)
	if err := a.Execute(context.Background(), f, nil); err != nil {
		t.Fatal(err)
	}
	// logging failure surfaces
	a.Logging = &LoggingAction{Broker: newFakeBroker(), Clock: newFakeClock()}
	if err := a.Execute(context.Background(), f, nil); err == nil {
		t.Fatal("logging error expected")
	}
	// pending export limit
	clk := newFakeClock()
	a = &IncidentAction{Pub: store, Exporter: &fakeExporter{}, Clock: clk, pending: maxPendingExports}
	if err := a.Execute(context.Background(), f, nil); !isCode(err, contracts.ErrResourceLimit) {
		t.Fatalf("pending limit: %v", err)
	}
	// publish failure
	f.Trigger.Severity = "bogus"
	if err := (&IncidentAction{Pub: store}).Execute(context.Background(), f, nil); err == nil {
		t.Fatal("publish error")
	}
	if a.Type() != "capture_incident" {
		t.Fatal("type")
	}
}

func TestStandardActions(t *testing.T) {
	if got := StandardActions(ActionDeps{}); len(got) != 0 {
		t.Fatal("no deps -> no actions")
	}
	all := StandardActions(ActionDeps{Pub: events.NewMemStore(events.Options{}), Broker: newFakeBroker(), Notifier: &fakeNotifier{},
		Pcap: &fakePcap{}, Macros: &fakeMacro{}, Flows: &fakeFlow{}, Exporter: &fakeExporter{}})
	var types []string
	for _, a := range all {
		types = append(types, a.Type())
	}
	want := "create_event,create_bookmark,start_logging,capture_incident,webhook,ntfy,start_pcap,run_macro,run_workflow"
	if strings.Join(types, ",") != want {
		t.Fatalf("got %s", strings.Join(types, ","))
	}
}

// End-to-end: console match -> create_event -> webhook sees the event ID.
func TestEngineWithStandardActions(t *testing.T) {
	store := events.NewMemStore(events.Options{})
	n := &fakeNotifier{}
	b := newFakeBroker(serial("s1", "a1"))
	acts := StandardActions(ActionDeps{Pub: store, Broker: b, Notifier: n})
	h := newHarness(t, Config{Broker: b, Actions: acts}, serial("s1", "a1"))
	h.b = b
	h.add(t, Trigger{Condition: Condition{Pattern: "reboot"}, Actions: []ActionSpec{
		{Type: "create_event"}, {Type: "create_bookmark"}, {Type: "webhook", Params: map[string]any{"target": "ntg_x"}}}})
	h.waitWatching(t, 1)
	b.sub(t, "s1").ch <- rx(1, "system reboot\n")
	h.rec.wait(t)
	page, _ := store.Query(context.Background(), events.Query{})
	if len(page.Items) != 1 || page.Items[0].Type != "trigger.fired" {
		t.Fatalf("events %+v", page.Items)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.got) != 1 || n.got[0] != "ntg_x|trigger.fired" {
		t.Fatalf("notify %q", n.got)
	}
}
