package dbstore

import (
	"context"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestEventRetention(t *testing.T) {
	ctx := context.Background()
	d, path := openDB(t)
	now := t0.Add(400 * 24 * time.Hour)
	o := Options{MaxEvents: 4, MaxAge: 24 * time.Hour, AuditMaxAge: 48 * time.Hour, Now: func() time.Time { return now }}
	s, err := NewEventStore(ctx, d, o)
	if err != nil {
		t.Fatal(err)
	}
	pub := func(st *EventStore, cat string, age time.Duration) contracts.Event {
		e, err := st.Publish(ctx, contracts.Event{Category: cat, Type: cat + ".x", TS: now.Add(-age)})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	pub(s, "usb", 0)                                                                 // 1: dropped by row cap
	pub(s, "usb", 0)                                                                 // 2: dropped by row cap
	pub(s, "usb", 30*time.Hour)                                                      // 3: too old (non-audit)
	keepAudit := pub(s, "audit", 30*time.Hour)                                       // 4: audit, within 48h
	pub(s, "audit", 72*time.Hour)                                                    // 5: audit, too old
	keep := []contracts.Event{keepAudit, pub(s, "usb", 0), pub(s, "usb", time.Hour)} // 6, 7
	n, err := s.EnforceRetention(ctx)
	if err != nil || n != 4 {
		t.Fatalf("removed %d %v", n, err)
	}
	p, _ := s.Query(ctx, events.Query{})
	if !eq(ids(p.Items, evID), ids(keep, evID)) {
		t.Fatalf("kept %v want %v", ids(p.Items, evID), ids(keep, evID))
	}
	// Row cap keeps the newest MaxEvents; restart continues ids.
	for range 6 {
		pub(s, "usb", 0)
	}
	if _, err := s.EnforceRetention(ctx); err != nil {
		t.Fatal(err)
	}
	p, _ = s.Query(ctx, events.Query{})
	if len(p.Items) != 4 || p.Items[3].ID != events.FormatID(13) {
		t.Fatalf("cap: %v", ids(p.Items, evID))
	}
	d.Close()
	d = reopen(t, path)
	s2, err := NewEventStore(ctx, d, o)
	if err != nil {
		t.Fatal(err)
	}
	if e := pub(s2, "usb", 0); e.ID != events.FormatID(14) {
		t.Fatalf("restart id %s", e.ID)
	}
	// Defaults and disabled limits.
	def, _ := NewEventStore(ctx, d, Options{})
	if def.opts.MaxEvents != DefaultMaxEvents || def.opts.MaxAge != DefaultEventMaxAge || def.opts.AuditMaxAge != DefaultAuditMaxAge {
		t.Fatalf("defaults: %+v", def.opts)
	}
	off, _ := NewEventStore(ctx, d, Options{MaxEvents: -1, MaxAge: -1, AuditMaxAge: -1})
	if n, err := off.EnforceRetention(ctx); err != nil || n != 0 {
		t.Fatalf("disabled: %d %v", n, err)
	}

	// RunRetention: runs immediately and on ticks, stops on cancel.
	for range 3 {
		pub(s2, "usb", 0)
	}
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { s2.RunRetention(rctx, 5*time.Millisecond); close(done) }()
	deadline := time.After(5 * time.Second)
	for {
		p, _ := s2.Query(ctx, events.Query{})
		if len(p.Items) <= 4 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("retention loop did not run")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	<-done

	// Errors: a closed db is logged and the loop continues until cancelled.
	d.Close()
	if _, err := s2.EnforceRetention(ctx); err == nil {
		t.Fatal("closed: want error")
	}
	rctx, cancel = context.WithCancel(ctx)
	done = make(chan struct{})
	go func() { s2.RunRetention(rctx, 0); close(done) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
	cctx, ccancel := context.WithCancel(ctx)
	ccancel()
	s2.RunRetention(cctx, time.Hour) // cancelled: returns after the failed pass
}

func TestEventRetentionDeleteErrors(t *testing.T) {
	ctx := context.Background()
	d, _ := openDB(t)
	for _, o := range []Options{
		{MaxAge: time.Hour, AuditMaxAge: -1, MaxEvents: -1},
		{MaxAge: -1, AuditMaxAge: time.Hour, MaxEvents: -1},
		{MaxAge: -1, AuditMaxAge: -1, MaxEvents: 1},
	} {
		s, err := NewEventStore(ctx, d, o)
		if err != nil {
			t.Fatal(err)
		}
		s.seq = 5
		// Make the events table unavailable while settings still work.
		if _, err := d.ExecContext(ctx, "ALTER TABLE events RENAME TO events_off"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.EnforceRetention(ctx); err == nil {
			t.Fatalf("%+v: want error", o)
		}
		if _, err := d.ExecContext(ctx, "ALTER TABLE events_off RENAME TO events"); err != nil {
			t.Fatal(err)
		}
	}
}
