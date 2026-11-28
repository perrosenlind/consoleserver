package riskapi

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

func openDB(t *testing.T) *db.DB {
	t.Helper()
	d, err := db.Open(context.Background(), db.Options{DSN: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)} }
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newStore(t *testing.T, d *db.DB, cfg StoreConfig) *DBStore {
	t.Helper()
	if cfg.PollInterval == 0 {
		cfg.PollInterval = 10 * time.Millisecond
	}
	s, err := NewDBStore(d, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestDBStoreLifecycle(t *testing.T) {
	ctx := context.Background()
	clk := newClock()
	sink := risk.NewChanSink(16)
	s := newStore(t, openDB(t), StoreConfig{Clock: clk.Now, Events: sink})
	var notes []contracts.Approval
	var mu sync.Mutex
	cancel := s.Subscribe(func(a contracts.Approval) { mu.Lock(); notes = append(notes, a); mu.Unlock() })
	defer cancel()

	a, err := s.Create(ctx, contracts.Approval{Source: contracts.SourceMCP, SessionID: "s1", DeviceID: "d1", Action: "send", Command: "reload", RuleID: "r1", Context: map[string]any{"k": "v"}})
	if err != nil {
		t.Fatal(err)
	}
	if a.ID == "" || a.State != contracts.ApprovalPending || !a.ExpiresAt.Equal(clk.Now().Add(risk.DefaultApprovalTTL)) {
		t.Fatalf("bad create %+v", a)
	}
	b, _ := s.Create(ctx, contracts.Approval{Source: contracts.SourceWeb, RuleID: "r2"})
	got, err := s.Get(ctx, a.ID)
	if err != nil || got.Command != "reload" || got.Context["k"] != "v" {
		t.Fatalf("get %+v %v", got, err)
	}
	if _, err := s.Get(ctx, "nope"); code(err) != contracts.ErrNotFound {
		t.Fatalf("want not found, got %v", err)
	}
	for _, tc := range []struct {
		f    risk.ListFilter
		want int
	}{
		{risk.ListFilter{}, 2}, {risk.ListFilter{State: contracts.ApprovalPending}, 2},
		{risk.ListFilter{Source: contracts.SourceMCP}, 1}, {risk.ListFilter{SessionID: "s1"}, 1},
		{risk.ListFilter{Limit: 1}, 1}, {risk.ListFilter{State: contracts.ApprovalDenied}, 0},
	} {
		l, err := s.List(ctx, tc.f)
		if err != nil || len(l) != tc.want {
			t.Fatalf("list %+v = %d %v", tc.f, len(l), err)
		}
	}
	l, _ := s.List(ctx, risk.ListFilter{})
	if l[0].ID != a.ID || l[1].ID != b.ID {
		t.Fatal("list not in creation order")
	}
	ap, err := s.Decide(ctx, a.ID, contracts.ApprovalApproved, "anonymous@WEB", "ok by me")
	if err != nil || ap.State != contracts.ApprovalApproved || ap.DecidedBy != "anonymous@WEB" || ap.Context["comment"] != "ok by me" {
		t.Fatalf("approve %+v %v", ap, err)
	}
	if _, err := s.Deny(ctx, a.ID, "x"); code(err) != contracts.ErrConflict {
		t.Fatalf("want conflict, got %v", err)
	}
	if _, err := s.Approve(ctx, "nope", "x"); code(err) != contracts.ErrNotFound {
		t.Fatalf("want not found, got %v", err)
	}
	if _, err := s.Decide(ctx, b.ID, contracts.ApprovalExpired, "x", ""); code(err) != contracts.ErrInvalid {
		t.Fatalf("want invalid, got %v", err)
	}
	dn, err := s.Deny(ctx, b.ID, "u@REST")
	if err != nil || dn.State != contracts.ApprovalDenied {
		t.Fatal(err)
	}
	w, err := s.Wait(ctx, a.ID)
	if err != nil || w.State != contracts.ApprovalApproved {
		t.Fatalf("wait decided %v %v", w.State, err)
	}
	if _, err := s.Wait(ctx, "nope"); code(err) != contracts.ErrNotFound {
		t.Fatal("wait not found")
	}
	mu.Lock()
	if len(notes) != 2 {
		t.Fatalf("notes = %d", len(notes))
	}
	mu.Unlock()
	if len(sink.C) < 4 {
		t.Fatalf("events = %d", len(sink.C))
	}
}

func TestDBStoreExpiryAndLimits(t *testing.T) {
	ctx := context.Background()
	clk := newClock()
	s := newStore(t, openDB(t), StoreConfig{Clock: clk.Now, TTL: time.Minute, MaxPending: 2})
	var n atomic.Int32
	s.Subscribe(func(contracts.Approval) { n.Add(1) })
	a, _ := s.Create(ctx, contracts.Approval{RuleID: "r"})
	explicit := clk.Now().Add(time.Hour)
	b, _ := s.Create(ctx, contracts.Approval{RuleID: "r", ExpiresAt: explicit})
	if !b.ExpiresAt.Equal(explicit) {
		t.Fatal("explicit expiry ignored")
	}
	if _, err := s.Create(ctx, contracts.Approval{RuleID: "r"}); code(err) != contracts.ErrResourceLimit {
		t.Fatalf("want resource_limit, got %v", err)
	}
	clk.Add(2 * time.Minute)
	ex, err := s.ExpireDue(ctx)
	if err != nil || len(ex) != 1 || ex[0].ID != a.ID || ex[0].State != contracts.ApprovalExpired || ex[0].DecidedBy != "system:ttl" {
		t.Fatalf("expire %+v %v", ex, err)
	}
	if ex, _ := s.ExpireDue(ctx); len(ex) != 0 {
		t.Fatal("expired twice")
	}
	if _, err := s.Approve(ctx, a.ID, "x"); code(err) != contracts.ErrConflict {
		t.Fatal("approve expired should conflict")
	}
	// Wait observes expiry by polling the clock.
	done := make(chan contracts.Approval, 1)
	go func() { w, _ := s.Wait(ctx, b.ID); done <- w }()
	time.Sleep(30 * time.Millisecond)
	clk.Add(2 * time.Hour)
	select {
	case w := <-done:
		if w.State != contracts.ApprovalExpired {
			t.Fatalf("state %s", w.State)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("wait did not observe expiry")
	}
	if n.Load() != 2 {
		t.Fatalf("notifications %d", n.Load())
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.Create(cctx, contracts.Approval{}); err == nil {
		t.Fatal("cancelled create succeeded")
	}
}

func TestDBStoreCrossProcess(t *testing.T) {
	ctx := context.Background()
	d := openDB(t)
	app := newStore(t, d, StoreConfig{})
	other := newStore(t, d, StoreConfig{})
	var decided, created atomic.Int32
	app.Subscribe(func(contracts.Approval) { decided.Add(1) })
	app.WatchCreated(func(contracts.Approval) { created.Add(1) })

	a, _ := app.Create(ctx, contracts.Approval{RuleID: "r"})
	if created.Load() != 1 {
		t.Fatal("local create not watched")
	}
	waitC := make(chan contracts.Approval, 1)
	go func() { w, _ := app.Wait(ctx, a.ID); waitC <- w }()
	time.Sleep(20 * time.Millisecond)
	if _, err := other.Approve(ctx, a.ID, "x@WEB"); err != nil {
		t.Fatal(err)
	}
	select {
	case w := <-waitC:
		if w.State != contracts.ApprovalApproved {
			t.Fatal(w.State)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("wait did not observe foreign decision")
	}
	// The first Sync only learns pre-existing approvals.
	pre, _ := other.Create(ctx, contracts.Approval{RuleID: "r"})
	_ = app.Sync(ctx)
	if created.Load() != 1 {
		t.Fatalf("pre-existing reported as created: %d", created.Load())
	}
	_, _ = other.Deny(ctx, pre.ID, "y")
	_ = app.Sync(ctx)
	if decided.Load() != 2 { // a (decided elsewhere) and pre
		t.Fatalf("decisions not reported: %d", decided.Load())
	}
	// Foreign creation and decision are reported by Sync, exactly once.
	b, _ := other.Create(ctx, contracts.Approval{RuleID: "r"})
	if err := app.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	if created.Load() != 2 {
		t.Fatalf("foreign create not seen: %d", created.Load())
	}
	_ = app.Sync(ctx)
	if decided.Load() != 2 || created.Load() != 2 {
		t.Fatalf("decided=%d created=%d", decided.Load(), created.Load())
	}
	_, _ = other.Deny(ctx, b.ID, "y")
	_ = app.Sync(ctx)
	_ = app.Sync(ctx)
	if decided.Load() != 3 {
		t.Fatalf("decided=%d", decided.Load())
	}
	// Local decision is not re-reported by Sync.
	c, _ := app.Create(ctx, contracts.Approval{RuleID: "r"})
	_, _ = app.Deny(ctx, c.ID, "z")
	_ = app.Sync(ctx)
	if decided.Load() != 4 {
		t.Fatalf("decided=%d", decided.Load())
	}
	// Wait honours ctx.
	e, _ := app.Create(ctx, contracts.Approval{RuleID: "r"})
	cctx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	if _, err := app.Wait(cctx, e.ID); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline, got %v", err)
	}
}

func TestDBStorePruneAndRun(t *testing.T) {
	ctx := context.Background()
	s := newStore(t, openDB(t), StoreConfig{MaxHistory: 2})
	var ids []string
	for i := 0; i < 4; i++ {
		a, _ := s.Create(ctx, contracts.Approval{RuleID: "r"})
		_, _ = s.Deny(ctx, a.ID, "x")
		ids = append(ids, a.ID)
	}
	p, _ := s.Create(ctx, contracts.Approval{RuleID: "r"})
	n, err := s.Prune(ctx)
	if err != nil || n != 2 {
		t.Fatalf("prune %d %v", n, err)
	}
	if _, err := s.Get(ctx, ids[0]); code(err) != contracts.ErrNotFound {
		t.Fatal("oldest not pruned")
	}
	if _, err := s.Get(ctx, p.ID); err != nil {
		t.Fatal("pending pruned")
	}
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { s.Run(rctx); close(done) }()
	time.Sleep(30 * time.Millisecond)
	cancel()
	<-done
	if _, err := NewDBStore(openDB(t), StoreConfig{}); err != nil {
		t.Fatal(err)
	}
}

func TestBoundedSet(t *testing.T) {
	b := newBoundedSet(0)
	b.add("a")
	b.add("a")
	b.add("b")
	if b.has("a") || !b.has("b") {
		t.Fatal("eviction")
	}
}
