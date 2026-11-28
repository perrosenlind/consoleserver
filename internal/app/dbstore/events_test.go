package dbstore

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var t0 = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

func newEventStore(t *testing.T) (*EventStore, string) {
	t.Helper()
	d, path := openDB(t)
	var mu sync.Mutex
	clock := t0
	s, err := NewEventStore(context.Background(), d, Options{Now: func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		clock = clock.Add(time.Second)
		return clock
	}})
	if err != nil {
		t.Fatal(err)
	}
	return s, path
}

func evID(e contracts.Event) string { return e.ID }

func TestEventPublishGetQuery(t *testing.T) {
	ctx := context.Background()
	s, path := newEventStore(t)
	_, err := s.Publish(ctx, contracts.Event{})
	wantCode(t, err, contracts.ErrInvalid)
	_, err = s.Publish(ctx, contracts.Event{Type: "x", Severity: "loud"})
	wantCode(t, err, contracts.ErrInvalid)

	in := []contracts.Event{
		{Category: "usb", Type: "usb.added", Message: "Adapter FT000001 plugged", AdapterID: "a1", Source: "system"},
		{Category: "trigger", Type: "trigger.incident", Severity: "error", SessionID: "s1", Data: map[string]any{"n": 1.0}},
		{Type: "misc.note", Message: "no category"},
		{Category: "usb", Type: "usb.removed", Severity: "warning", AdapterID: "a1", DeviceID: "d1"},
		{Category: "health", Type: "health.ok", TS: t0.Add(-time.Hour)},
	}
	var out []contracts.Event
	for _, e := range in {
		got, err := s.Publish(ctx, e)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, got)
	}
	if out[0].ID != events.FormatID(1) || out[4].ID != events.FormatID(5) {
		t.Fatalf("ids: %s %s", out[0].ID, out[4].ID)
	}
	if out[2].Category != DefaultEventCategory || out[0].Severity != "info" || out[0].TS.IsZero() {
		t.Fatalf("defaults: %+v", out[2])
	}

	g, err := s.Get(ctx, out[1].ID)
	if err != nil || g.Type != "trigger.incident" || g.SessionID != "s1" || g.Data["n"] != 1.0 {
		t.Fatalf("get: %+v %v", g, err)
	}
	g, _ = s.Get(ctx, out[0].ID)
	if g.Data != nil || g.Source != "system" || g.AdapterID != "a1" {
		t.Fatalf("get0: %+v", g)
	}
	_, err = s.Get(ctx, "bogus")
	wantCode(t, err, contracts.ErrNotFound)
	_, err = s.Get(ctx, events.FormatID(99))
	wantCode(t, err, contracts.ErrNotFound)

	cases := []struct {
		name string
		q    events.Query
		want []int
	}{
		{"all", events.Query{}, []int{0, 1, 2, 3, 4}},
		{"desc", events.Query{Desc: true}, []int{4, 3, 2, 1, 0}},
		{"since", events.Query{Since: out[1].ID}, []int{2, 3, 4}},
		{"since desc", events.Query{Since: out[3].ID, Desc: true}, []int{2, 1, 0}},
		{"since+cursor max", events.Query{Since: out[0].ID, Cursor: out[2].ID}, []int{3, 4}},
		{"since+cursor desc min", events.Query{Since: out[3].ID, Cursor: out[1].ID, Desc: true}, []int{0}},
		{"category", events.Query{Filter: events.Filter{Categories: []string{"usb", "health"}}}, []int{0, 3, 4}},
		{"type exact", events.Query{Filter: events.Filter{Types: []string{"usb.removed"}}}, []int{3}},
		{"type prefix", events.Query{Filter: events.Filter{Types: []string{"usb.added", "trig*"}}}, []int{0, 1}},
		{"min severity", events.Query{Filter: events.Filter{MinSeverity: "warning"}}, []int{1, 3}},
		{"session", events.Query{Filter: events.Filter{SessionID: "s1"}}, []int{1}},
		{"adapter+device", events.Query{Filter: events.Filter{AdapterID: "a1", DeviceID: "d1"}}, []int{3}},
		{"source", events.Query{Filter: events.Filter{Sources: []contracts.Source{"system"}}}, []int{0}},
		{"text", events.Query{Filter: events.Filter{Text: "ft000001"}}, []int{0}},
		{"from/to", events.Query{From: t0.Add(-2 * time.Hour), To: t0}, []int{4}},
		{"from", events.Query{From: t0}, []int{0, 1, 2, 3}},
	}
	for _, c := range cases {
		p, err := s.Query(ctx, c.q)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var want []string
		for _, i := range c.want {
			want = append(want, out[i].ID)
		}
		if !eq(ids(p.Items, evID), want) || p.NextCursor != "" {
			t.Fatalf("%s: got %v next %q want %v", c.name, ids(p.Items, evID), p.NextCursor, want)
		}
	}

	// Paging with cursor.
	p, _ := s.Query(ctx, events.Query{Limit: 2})
	if len(p.Items) != 2 || p.NextCursor != out[1].ID {
		t.Fatalf("page1: %v %q", ids(p.Items, evID), p.NextCursor)
	}
	p, _ = s.Query(ctx, events.Query{Limit: 2, Cursor: p.NextCursor})
	if !eq(ids(p.Items, evID), []string{out[2].ID, out[3].ID}) || p.NextCursor != out[3].ID {
		t.Fatalf("page2: %v %q", ids(p.Items, evID), p.NextCursor)
	}
	p, _ = s.Query(ctx, events.Query{Limit: 5000}) // clamped
	if len(p.Items) != 5 {
		t.Fatal("clamp")
	}

	_, err = s.Query(ctx, events.Query{Since: "01ABC"})
	wantCode(t, err, contracts.ErrInvalid)
	_, err = s.Query(ctx, events.Query{Filter: events.Filter{MinSeverity: "nope"}})
	wantCode(t, err, contracts.ErrInvalid)

	// Prune.
	n, err := s.Prune(ctx, t0)
	if err != nil || n != 1 {
		t.Fatalf("prune %d %v", n, err)
	}

	// Restart: sequence continues.
	s.d.Close()
	s2, err := NewEventStore(ctx, reopen(t, path), Options{})
	if err != nil {
		t.Fatal(err)
	}
	e, err := s2.Publish(ctx, contracts.Event{Category: "usb", Type: "usb.added"})
	if err != nil || e.ID != events.FormatID(6) {
		t.Fatalf("after restart: %s %v", e.ID, err)
	}
	p, _ = s2.Query(ctx, events.Query{Since: out[3].ID})
	if !eq(ids(p.Items, evID), []string{e.ID}) {
		t.Fatalf("since across restart: %v", ids(p.Items, evID))
	}

	// Closed db.
	s2.d.Close()
	if _, err := s2.Publish(ctx, contracts.Event{Type: "x"}); err == nil {
		t.Fatal("closed: publish")
	}
	if _, err := s2.Query(ctx, events.Query{}); err == nil {
		t.Fatal("closed: query")
	}
	if _, err := s2.Get(ctx, e.ID); err == nil {
		t.Fatal("closed: get")
	}
	if _, err := NewEventStore(ctx, s2.d, Options{}); err == nil {
		t.Fatal("closed: open")
	}
	// A failed publish does not consume a sequence number.
	if s2.seq != 6 {
		t.Fatalf("seq %d", s2.seq)
	}
}

func TestEventQueryScanBudget(t *testing.T) {
	ctx := context.Background()
	s, _ := newEventStore(t)
	oldBatch, oldMax := scanBatch, maxScan
	scanBatch, maxScan = 3, 6
	t.Cleanup(func() { scanBatch, maxScan = oldBatch, oldMax })
	var last contracts.Event
	for i := range 10 {
		typ := "noise"
		if i == 9 {
			typ = "needle"
		}
		e, err := s.Publish(ctx, contracts.Event{Category: "c", Type: typ, Message: typ})
		if err != nil {
			t.Fatal(err)
		}
		last = e
	}
	// Text filter is applied in Go: the first call stops after maxScan rows.
	p, err := s.Query(ctx, events.Query{Filter: events.Filter{Text: "needle"}})
	if err != nil || len(p.Items) != 0 || p.NextCursor != events.FormatID(6) {
		t.Fatalf("budget page: %v %q %v", ids(p.Items, evID), p.NextCursor, err)
	}
	p, err = s.Query(ctx, events.Query{Filter: events.Filter{Text: "needle"}, Cursor: p.NextCursor})
	if err != nil || len(p.Items) != 1 || p.Items[0].ID != last.ID || p.NextCursor != "" {
		t.Fatalf("continue: %v %q %v", ids(p.Items, evID), p.NextCursor, err)
	}
	// Multi-batch scan that fills the page.
	p, _ = s.Query(ctx, events.Query{Filter: events.Filter{Text: "noise"}, Limit: 4})
	if len(p.Items) != 4 || p.NextCursor != events.FormatID(4) {
		t.Fatalf("multi-batch: %v %q", ids(p.Items, evID), p.NextCursor)
	}
}

func TestEventSubscriptions(t *testing.T) {
	ctx := context.Background()
	s, _ := newEventStore(t)
	usb, err := s.Subscribe(events.Filter{Categories: []string{"usb"}}, 4)
	if err != nil {
		t.Fatal(err)
	}
	slow, err := s.Subscribe(events.Filter{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if st := s.Stats(); st.Subscribers != 2 {
		t.Fatalf("stats: %+v", st)
	}
	pub := func(cat string) contracts.Event {
		e, err := s.Publish(ctx, contracts.Event{Category: cat, Type: cat + ".x"})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	e1 := pub("usb")
	pub("health")
	e3 := pub("usb")
	for _, want := range []contracts.Event{e1, e3} {
		select {
		case got := <-usb.C():
			if got.ID != want.ID {
				t.Fatalf("got %s want %s", got.ID, want.ID)
			}
			if g, _ := s.Get(ctx, got.ID); g.ID != got.ID {
				t.Fatal("delivered event not persisted")
			}
		case <-time.After(time.Second):
			t.Fatal("no delivery")
		}
	}
	// The slow subscriber (buffer 1) dropped the rest without blocking us.
	if slow.Dropped() != 2 {
		t.Fatalf("dropped %d", slow.Dropped())
	}
	if got := <-slow.C(); got.ID != e1.ID {
		t.Fatalf("slow got %s", got.ID)
	}
	usb.Close()
	slow.Close()
	if _, ok := <-usb.C(); ok {
		t.Fatal("channel not closed")
	}

	// Subscriber limit.
	s2, _ := newEventStore(t)
	s2lim, err := NewEventStore(ctx, s2.d, Options{MaxSubscribers: 1})
	if err != nil {
		t.Fatal(err)
	}
	a, err := s2lim.Subscribe(events.Filter{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	_, err = s2lim.Subscribe(events.Filter{}, 0)
	wantCode(t, err, contracts.ErrResourceLimit)
}

func TestEventConcurrentPublishOrdering(t *testing.T) {
	ctx := context.Background()
	s, _ := newEventStore(t)
	sub, _ := s.Subscribe(events.Filter{}, 1000)
	defer sub.Close()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 10 {
				if _, err := s.Publish(ctx, contracts.Event{Category: "c", Type: "t"}); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	// Live delivery order equals id order (publish is serialised).
	prev := ""
	for range 80 {
		e := <-sub.C()
		if e.ID <= prev {
			t.Fatalf("out of order: %s after %s", e.ID, prev)
		}
		prev = e.ID
	}
	p, _ := s.Query(ctx, events.Query{Limit: 1000})
	if len(p.Items) != 80 || p.Items[79].ID != events.FormatID(80) {
		t.Fatalf("persisted %d", len(p.Items))
	}
}

func TestEventRepoAPI(t *testing.T) {
	ctx := context.Background()
	s, _ := newEventStore(t)
	sub, _ := s.Subscribe(events.Filter{}, 8)
	defer sub.Close()
	var all []contracts.Event
	for i := range 5 {
		cat := "audit"
		if i%2 == 1 {
			cat = "usb"
		}
		e, err := s.AppendEvent(ctx, contracts.Event{ID: "ignored", Category: cat, Type: "t"})
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, e)
	}
	if all[0].ID != events.FormatID(1) {
		t.Fatalf("id not assigned: %s", all[0].ID)
	}
	if e := <-sub.C(); e.ID != all[0].ID {
		t.Fatal("AppendEvent not fanned out")
	}
	got, err := s.ListEvents(ctx, api.EventQuery{})
	if err != nil || len(got) != 5 {
		t.Fatalf("list %d %v", len(got), err)
	}
	got, _ = s.ListEvents(ctx, api.EventQuery{Since: all[1].ID, Category: "audit", Limit: 1})
	if len(got) != 1 || got[0].ID != all[2].ID {
		t.Fatalf("filtered: %v", ids(got, evID))
	}
	// Limits above one Query page are served by paging.
	oldBatch := scanBatch
	scanBatch = 2
	t.Cleanup(func() { scanBatch = oldBatch })
	got, _ = s.ListEvents(ctx, api.EventQuery{Limit: 1001})
	if len(got) != 5 {
		t.Fatalf("big limit: %d", len(got))
	}
	_, err = s.ListEvents(ctx, api.EventQuery{Since: "not-an-event-id"})
	wantCode(t, err, contracts.ErrInvalid)
}
