package dbstore

import (
	"context"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/events"
	brokerstore "github.com/perrosenlind/consoleserver/internal/broker/store"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// The broker writes events into the shared table with its own ids (ULIDs
// and "<type>:<session>:<ts>"); the app's queries only cover ev_ ids, so
// without ImportForeign they were invisible (regression: no risk events in
// GET /api/v1/events or the Policy timeline).
func TestImportForeignBrokerEvents(t *testing.T) {
	ctx := context.Background()
	s, _ := newEventStore(t)
	bs := brokerstore.NewDB(s.d)
	ts := t0.Add(-time.Minute)
	for _, ev := range []contracts.Event{
		{ID: "risk.blocked:s1:2026-05-01T11:59:00Z", TS: ts, Category: "risk", Type: "risk.blocked", Severity: "warning",
			SessionID: "s1", AdapterID: "a1", Source: contracts.SourceWeb, Data: map[string]any{"rule_id": "vendor.fortinet.factory-reset"}},
		{ID: "ev_broker", TS: ts.Add(time.Second), Category: "audit", Type: "session.opened", SessionID: "s1"},
		{ID: "apr_1:approval.created", TS: ts.Add(2 * time.Second), Category: "risk", Type: "approval.created", Severity: "bogus"},
	} {
		if err := bs.AppendEvent(ctx, ev); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Publish(ctx, contracts.Event{Category: "usb", Type: "usb.added"}); err != nil {
		t.Fatal(err)
	}
	// Before the import the broker rows are invisible.
	p, err := s.Query(ctx, events.Query{Categories: []string{"risk"}})
	if err != nil || len(p.Items) != 0 {
		t.Fatalf("before import: %+v %v", p.Items, err)
	}
	sub, err := s.Subscribe(events.Filter{}, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	n, err := s.ImportForeign(ctx, 2)
	if err != nil || n != 2 {
		t.Fatalf("import: %d %v", n, err)
	}
	if n, err = s.ImportForeign(ctx, 0); err != nil || n != 1 {
		t.Fatalf("import rest: %d %v", n, err)
	}
	if n, _ = s.ImportForeign(ctx, 0); n != 0 {
		t.Fatalf("nothing left: %d", n)
	}
	p, err = s.Query(ctx, events.Query{Categories: []string{"risk"}})
	if err != nil || len(p.Items) != 2 {
		t.Fatalf("risk events: %+v %v", p.Items, err)
	}
	b := p.Items[0]
	if _, ok := events.ParseID(b.ID); !ok || b.Type != "risk.blocked" || b.SessionID != "s1" || b.AdapterID != "a1" ||
		b.Source != contracts.SourceWeb || b.Data["rule_id"] != "vendor.fortinet.factory-reset" || !b.TS.Equal(ts) {
		t.Fatalf("imported event: %+v", b)
	}
	if p.Items[1].Severity != "info" {
		t.Fatalf("invalid severity normalized: %+v", p.Items[1])
	}
	all, _ := s.Query(ctx, events.Query{})
	if len(all.Items) != 4 {
		t.Fatalf("all: %d", len(all.Items))
	}
	select {
	case ev := <-sub.C():
		if ev.Type != "usb.added" && ev.Type != "risk.blocked" {
			t.Fatalf("fan-out: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("imported events are not fanned out")
	}
}

func TestRunImportStopsOnCancel(t *testing.T) {
	s, _ := newEventStore(t)
	bs := brokerstore.NewDB(s.d)
	ctx, cancel := context.WithCancel(context.Background())
	if err := bs.AppendEvent(ctx, contracts.Event{Category: "risk", Type: "risk.blocked"}); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { s.RunImport(ctx, time.Millisecond); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		p, _ := s.Query(context.Background(), events.Query{Categories: []string{"risk"}})
		if len(p.Items) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("RunImport did not import")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
}

// A backlog of old broker events (first import after an upgrade) is stored
// but not fanned out, so notification routes do not fire for stale events.
func TestImportForeignOldEventsNotFannedOut(t *testing.T) {
	ctx := context.Background()
	s, _ := newEventStore(t)
	bs := brokerstore.NewDB(s.d)
	if err := bs.AppendEvent(ctx, contracts.Event{TS: t0.Add(-time.Hour), Category: "risk", Type: "risk.blocked"}); err != nil {
		t.Fatal(err)
	}
	sub, err := s.Subscribe(events.Filter{}, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	if n, err := s.ImportForeign(ctx, 0); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if p, _ := s.Query(ctx, events.Query{Categories: []string{"risk"}}); len(p.Items) != 1 {
		t.Fatal("old event not stored")
	}
	select {
	case ev := <-sub.C():
		t.Fatalf("stale event fanned out: %+v", ev)
	case <-time.After(50 * time.Millisecond):
	}
}
