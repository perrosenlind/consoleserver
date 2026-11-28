package risk

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func errCode(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func newTestStore(clk *fakeClock, cfg MemConfig) *MemStore {
	cfg.Clock = clk.Now
	return NewMemStore(cfg)
}

func TestApprovalLifecycle(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	sink := NewChanSink(16)
	s := newTestStore(clk, MemConfig{TTL: time.Minute, Events: sink})

	a, err := s.Create(ctx, contracts.Approval{Source: contracts.SourceMCP, SessionID: "s1", Action: "send", Command: "reboot", RuleID: "r", Context: map[string]any{"k": 1}, State: contracts.ApprovalApproved, DecidedBy: "x"})
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == "" || a.State != contracts.ApprovalPending || a.DecidedBy != "" || !a.CreatedAt.Equal(clk.Now()) || !a.ExpiresAt.Equal(clk.Now().Add(time.Minute)) {
		t.Fatalf("%+v", a)
	}
	// returned copies are independent
	a.Context["k"] = 2
	got, err := s.Get(ctx, a.ID)
	if err != nil || got.Context["k"] != 1 {
		t.Fatalf("Get %+v %v", got, err)
	}
	ap, err := s.Approve(ctx, a.ID, "ui:anonymous")
	if err != nil || ap.State != contracts.ApprovalApproved || ap.DecidedBy != "ui:anonymous" {
		t.Fatalf("%+v %v", ap, err)
	}
	if _, err := s.Deny(ctx, a.ID, "x"); errCode(err) != contracts.ErrConflict {
		t.Fatalf("decide twice: %v", err)
	}
	if _, err := s.Approve(ctx, "nope", "x"); errCode(err) != contracts.ErrNotFound {
		t.Fatalf("%v", err)
	}
	if _, err := s.Get(ctx, "nope"); errCode(err) != contracts.ErrNotFound {
		t.Fatalf("%v", err)
	}
	b, _ := s.Create(ctx, contracts.Approval{Action: "config.apply"})
	if d, err := s.Deny(ctx, b.ID, "ops"); err != nil || d.State != contracts.ApprovalDenied {
		t.Fatalf("%+v %v", d, err)
	}
	var types []string
	for len(sink.C) > 0 {
		e := <-sink.C
		if e.Category != "risk" {
			t.Fatalf("category %q", e.Category)
		}
		types = append(types, e.Type)
	}
	want := []string{"approval.created", "approval.approved", "approval.created", "approval.denied"}
	if len(types) != len(want) {
		t.Fatalf("events %v", types)
	}
	for i := range want {
		if types[i] != want[i] {
			t.Fatalf("events %v", types)
		}
	}
}

func TestApprovalExpiry(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	s := newTestStore(clk, MemConfig{TTL: time.Minute})
	var notified []contracts.Approval
	var mu sync.Mutex
	cancel := s.Subscribe(func(a contracts.Approval) { mu.Lock(); notified = append(notified, a); mu.Unlock() })
	a, _ := s.Create(ctx, contracts.Approval{Action: "send"})
	custom, _ := s.Create(ctx, contracts.Approval{Action: "send", ExpiresAt: clk.Now().Add(time.Hour)})
	past, _ := s.Create(ctx, contracts.Approval{Action: "send", ExpiresAt: clk.Now().Add(-time.Hour)})
	if !past.ExpiresAt.Equal(clk.Now().Add(time.Minute)) {
		t.Fatal("past ExpiresAt should default to TTL")
	}
	clk.Advance(59 * time.Second)
	if exp, _ := s.ExpireDue(ctx); len(exp) != 0 {
		t.Fatal("expired early")
	}
	clk.Advance(time.Second) // exactly at ExpiresAt: expired
	exp, _ := s.ExpireDue(ctx)
	if len(exp) != 2 || exp[0].ID != a.ID || exp[0].State != contracts.ApprovalExpired || exp[0].DecidedBy != "system:ttl" {
		t.Fatalf("%+v", exp)
	}
	if _, err := s.Approve(ctx, a.ID, "late"); errCode(err) != contracts.ErrConflict {
		t.Fatalf("approve expired: %v", err)
	}
	// lazy expiry on Get
	clk.Advance(time.Hour)
	if g, _ := s.Get(ctx, custom.ID); g.State != contracts.ApprovalExpired {
		t.Fatalf("lazy %+v", g)
	}
	mu.Lock()
	n := len(notified)
	mu.Unlock()
	if n != 3 {
		t.Fatalf("notified %d", n)
	}
	cancel()
	b, _ := s.Create(ctx, contracts.Approval{})
	s.Deny(ctx, b.ID, "x")
	mu.Lock()
	defer mu.Unlock()
	if len(notified) != 3 {
		t.Fatal("cancelled subscriber called")
	}
}

func TestApprovalWait(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	s := newTestStore(clk, MemConfig{TTL: time.Minute})
	a, _ := s.Create(ctx, contracts.Approval{Action: "send"})

	const waiters = 5
	var wg sync.WaitGroup
	results := make(chan contracts.Approval, waiters)
	for i := 0; i < waiters; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r, err := s.Wait(ctx, a.ID)
			if err != nil {
				t.Error(err)
			}
			results <- r
		}()
	}
	time.Sleep(10 * time.Millisecond)
	if _, err := s.Approve(ctx, a.ID, "ops"); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	close(results)
	for r := range results {
		if r.State != contracts.ApprovalApproved {
			t.Fatalf("waiter got %s", r.State)
		}
	}
	// already decided returns immediately
	if r, err := s.Wait(ctx, a.ID); err != nil || r.State != contracts.ApprovalApproved {
		t.Fatal(r, err)
	}
	if _, err := s.Wait(ctx, "nope"); errCode(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	// ctx cancel
	b, _ := s.Create(ctx, contracts.Approval{})
	cctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, err := s.Wait(cctx, b.ID); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	// expiry wakes waiters
	done := make(chan contracts.Approval, 1)
	go func() { r, _ := s.Wait(ctx, b.ID); done <- r }()
	time.Sleep(5 * time.Millisecond)
	clk.Advance(2 * time.Minute)
	s.ExpireDue(ctx)
	select {
	case r := <-done:
		if r.State != contracts.ApprovalExpired {
			t.Fatal(r.State)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter not woken by expiry")
	}
	// Wait itself expires lazily
	c, _ := s.Create(ctx, contracts.Approval{})
	clk.Advance(2 * time.Minute)
	if r, err := s.Wait(ctx, c.ID); err != nil || r.State != contracts.ApprovalExpired {
		t.Fatal(r, err)
	}
}

func TestApprovalBounds(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	s := newTestStore(clk, MemConfig{MaxPending: 2, MaxHistory: 2, TTL: time.Minute})
	a1, _ := s.Create(ctx, contracts.Approval{})
	s.Create(ctx, contracts.Approval{})
	if _, err := s.Create(ctx, contracts.Approval{}); errCode(err) != contracts.ErrResourceLimit {
		t.Fatalf("expected resource_limit, got %v", err)
	}
	s.Deny(ctx, a1.ID, "x")
	if _, err := s.Create(ctx, contracts.Approval{}); err != nil {
		t.Fatal(err)
	}
	// history bound: decide everything, only 2 decided remain
	all, _ := s.List(ctx, ListFilter{})
	for _, a := range all {
		s.Approve(ctx, a.ID, "x")
	}
	all, _ = s.List(ctx, ListFilter{})
	if len(all) != 2 {
		t.Fatalf("history %d", len(all))
	}
	if _, err := s.Get(ctx, a1.ID); errCode(err) != contracts.ErrNotFound {
		t.Fatal("oldest decided should be evicted")
	}
	// expiry frees pending capacity inside Create
	s2 := newTestStore(clk, MemConfig{MaxPending: 1, TTL: time.Minute})
	s2.Create(ctx, contracts.Approval{})
	clk.Advance(time.Hour)
	if _, err := s2.Create(ctx, contracts.Approval{}); err != nil {
		t.Fatal(err)
	}
	// full store with nothing due
	if _, err := s2.Create(ctx, contracts.Approval{}); errCode(err) != contracts.ErrResourceLimit {
		t.Fatal(err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s2.Create(cctx, contracts.Approval{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}

func TestApprovalList(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	s := newTestStore(clk, MemConfig{})
	var ids []string
	for i, src := range []contracts.Source{contracts.SourceWeb, contracts.SourceMCP, contracts.SourceWeb, contracts.SourceREST} {
		a, _ := s.Create(ctx, contracts.Approval{Source: src, SessionID: []string{"s1", "s2"}[i%2]})
		ids = append(ids, a.ID)
	}
	s.Approve(ctx, ids[1], "x")
	tests := []struct {
		f    ListFilter
		want []string
	}{
		{ListFilter{}, ids},
		{ListFilter{State: contracts.ApprovalPending}, []string{ids[0], ids[2], ids[3]}},
		{ListFilter{Source: contracts.SourceWeb}, []string{ids[0], ids[2]}},
		{ListFilter{SessionID: "s2"}, []string{ids[1], ids[3]}},
		{ListFilter{Limit: 2}, ids[:2]},
	}
	for i, tt := range tests {
		got, err := s.List(ctx, tt.f)
		if err != nil || len(got) != len(tt.want) {
			t.Fatalf("%d: %v %v", i, got, err)
		}
		for j := range got {
			if got[j].ID != tt.want[j] {
				t.Fatalf("%d: order %v", i, got)
			}
		}
	}
}

func TestChanSinkDrops(t *testing.T) {
	s := NewChanSink(0)
	s.Emit(contracts.Event{ID: "1"})
	s.Emit(contracts.Event{ID: "2"})
	if s.Dropped() != 1 || len(s.C) != 1 {
		t.Fatalf("dropped %d", s.Dropped())
	}
}

func TestMemStoreRun(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	s := newTestStore(clk, MemConfig{TTL: time.Second})
	a, _ := s.Create(context.Background(), contracts.Approval{})
	clk.Advance(time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Run(ctx, time.Millisecond); close(done) }()
	r, err := s.Wait(context.Background(), a.ID) // Wait expires lazily too; Run must not race
	if err != nil || r.State != contracts.ApprovalExpired {
		t.Fatal(r, err)
	}
	b, _ := s.Create(context.Background(), contracts.Approval{})
	clk.Advance(time.Minute)
	deadline := time.After(2 * time.Second)
	for {
		g, _ := s.Get(context.Background(), b.ID)
		if g.State == contracts.ApprovalExpired {
			break
		}
		select {
		case <-deadline:
			t.Fatal("janitor did not expire")
		case <-time.After(time.Millisecond):
		}
	}
	cancel()
	<-done
	// default interval path
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	s.Run(ctx2, 0)
	if NewMemStore(MemConfig{}).cfg.Clock == nil {
		t.Fatal("default clock")
	}
}

func TestSubscriberMayCallStore(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC))
	s := newTestStore(clk, MemConfig{})
	var follow contracts.Approval
	s.Subscribe(func(a contracts.Approval) {
		if a.Action == "first" {
			follow, _ = s.Create(ctx, contracts.Approval{Action: "second"})
		}
	})
	a, _ := s.Create(ctx, contracts.Approval{Action: "first"})
	s.Approve(ctx, a.ID, "x")
	if follow.ID == "" {
		t.Fatal("re-entrant create failed")
	}
}
