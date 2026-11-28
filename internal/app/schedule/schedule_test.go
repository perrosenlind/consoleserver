package schedule

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/workflow/clock"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type fakeTrigger struct {
	mu   sync.Mutex
	reqs []TriggerRequest
	err  error
	ch   chan TriggerRequest
}

func newTrigger() *fakeTrigger { return &fakeTrigger{ch: make(chan TriggerRequest, 100)} }

func (f *fakeTrigger) TriggerWorkflow(ctx context.Context, req TriggerRequest) (string, error) {
	f.mu.Lock()
	f.reqs = append(f.reqs, req)
	err := f.err
	f.mu.Unlock()
	f.ch <- req
	if err != nil {
		return "", err
	}
	return "run-" + req.ScheduleID, nil
}

func (f *fakeTrigger) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.reqs)
}

type env struct {
	t     *testing.T
	s     *Scheduler
	clk   *clock.Fake
	trig  *fakeTrigger
	fired chan Schedule
	store *MemoryStore
	stop  func()
}

func newEnv(t *testing.T, start time.Time, mod func(*Config)) *env {
	e := &env{t: t, clk: clock.NewFake(start), trig: newTrigger(), fired: make(chan Schedule, 100), store: NewMemoryStore()}
	cfg := Config{Store: e.store, Trigger: e.trig, Clock: e.clk, Rand: func(n int64) int64 { return n / 2 },
		OnFire: func(s Schedule, runID string, err error) { e.fired <- s }}
	if mod != nil {
		mod(&cfg)
	}
	e.s = New(cfg)
	return e
}

func (e *env) run() {
	if err := e.s.Load(context.Background()); err != nil {
		e.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- e.s.Run(ctx) }()
	e.stop = func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			e.t.Error(err)
		}
	}
	e.t.Cleanup(e.stop)
}

// advanceTo moves the fake clock to t once the scheduler has armed a timer.
func (e *env) advanceTo(t time.Time) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := e.clk.BlockUntil(ctx, 1); err != nil {
		e.t.Fatal("scheduler never armed a timer")
	}
	e.clk.Set(t)
}

func (e *env) expectFire() Schedule {
	e.t.Helper()
	select {
	case s := <-e.fired:
		return s
	case <-time.After(5 * time.Second):
		e.t.Fatal("no fire")
	}
	return Schedule{}
}

func (e *env) expectNoFire() {
	e.t.Helper()
	select {
	case s := <-e.fired:
		e.t.Fatalf("unexpected fire %+v", s)
	case <-time.After(30 * time.Millisecond):
	}
}

var start = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)

func TestOnceSchedule(t *testing.T) {
	e := newEnv(t, start, nil)
	e.run()
	at := start.Add(time.Hour).In(mustLoc(t, "Europe/Stockholm"))
	sc, err := e.s.Add(context.Background(), Schedule{ID: "once", WorkflowID: "wf", Kind: KindOnce, At: at, Enabled: true, Inputs: map[string]any{"x": 1}})
	if err != nil {
		t.Fatal(err)
	}
	if sc.At.Location() != time.UTC || !sc.NextRun.Equal(start.Add(time.Hour)) {
		t.Fatalf("%+v", sc)
	}
	e.advanceTo(start.Add(time.Hour))
	f := e.expectFire()
	if f.Enabled || !f.NextRun.IsZero() || f.RunCount != 1 || f.LastRunID != "run-once" {
		t.Fatalf("%+v", f)
	}
	req := e.trig.reqs[0]
	if req.WorkflowID != "wf" || req.Inputs["x"] != 1 || !req.ScheduledFor.Equal(start.Add(time.Hour)) || req.Missed {
		t.Fatalf("%+v", req)
	}
	stored, _ := e.store.ListSchedules(context.Background())
	if stored[0].RunCount != 1 {
		t.Fatal("not persisted")
	}
}

func TestIntervalAndJitter(t *testing.T) {
	e := newEnv(t, start, nil)
	e.run()
	sc, err := e.s.Add(context.Background(), Schedule{ID: "iv", WorkflowID: "wf", Kind: KindInterval, Every: contracts.Duration(10 * time.Minute),
		Jitter: contracts.Duration(time.Minute), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if !sc.NextRun.Equal(start.Add(10*time.Minute)) || !sc.NextFire.Equal(start.Add(10*time.Minute+30*time.Second)) {
		t.Fatalf("%+v", sc)
	}
	e.advanceTo(start.Add(10 * time.Minute))
	e.expectNoFire() // jitter not elapsed
	e.advanceTo(start.Add(10*time.Minute + 30*time.Second))
	f := e.expectFire()
	if !f.NextRun.Equal(start.Add(20*time.Minute)) || e.trig.reqs[0].ScheduledFor != start.Add(10*time.Minute) {
		t.Fatalf("%+v", f)
	}
	e.advanceTo(start.Add(20*time.Minute + 30*time.Second))
	if f := e.expectFire(); f.RunCount != 2 {
		t.Fatal(f.RunCount)
	}
}

func TestCronScheduleAcrossDST(t *testing.T) {
	// Daily 02:30 America/New_York; DST starts 2026-03-08.
	e := newEnv(t, time.Date(2026, 3, 7, 12, 0, 0, 0, time.UTC), nil)
	e.run()
	sc, err := e.s.Add(context.Background(), Schedule{ID: "c", WorkflowID: "wf", Kind: KindCron, Cron: "30 2 * * *", Timezone: "America/New_York", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	want := []time.Time{
		time.Date(2026, 3, 8, 7, 0, 0, 0, time.UTC),  // gap -> 03:00 EDT
		time.Date(2026, 3, 9, 6, 30, 0, 0, time.UTC), // 02:30 EDT
	}
	if !sc.NextRun.Equal(want[0]) {
		t.Fatalf("next %v", sc.NextRun)
	}
	for i, w := range want {
		e.advanceTo(w)
		f := e.expectFire()
		if i+1 < len(want) && !f.NextRun.Equal(want[i+1]) {
			t.Fatalf("after fire %d next=%v", i, f.NextRun)
		}
	}
	got := Preview(&sc, time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC), 2)
	if !got[0].Equal(time.Date(2026, 11, 1, 7, 30, 0, 0, time.UTC)) || !got[1].Equal(time.Date(2026, 11, 2, 7, 30, 0, 0, time.UTC)) {
		t.Fatalf("fall preview %v", got)
	}
}

func TestMissedRunPolicies(t *testing.T) {
	for _, pol := range []MissedPolicy{MissedSkip, MissedRunOnce} {
		t.Run(string(pol), func(t *testing.T) {
			store := NewMemoryStore()
			// Persisted state from before a restart: next run was 3 hours ago.
			_ = store.SaveSchedule(context.Background(), Schedule{ID: "h", WorkflowID: "wf", Kind: KindCron, Cron: "@hourly", Enabled: true,
				MissedPolicy: pol, NextRun: start.Add(-3 * time.Hour), NextFire: start.Add(-3 * time.Hour), CreatedAt: start.Add(-24 * time.Hour)})
			e := newEnv(t, start.Add(10*time.Minute), func(c *Config) { c.Store = store })
			e.run()
			f := e.expectFire()
			if !f.NextRun.Equal(start.Add(time.Hour)) || f.MissedCount != 1 {
				t.Fatalf("%+v", f)
			}
			if pol == MissedSkip {
				if e.trig.count() != 0 || f.RunCount != 0 {
					t.Fatal("skip policy must not trigger")
				}
			} else {
				if e.trig.count() != 1 || !e.trig.reqs[0].Missed || f.RunCount != 1 {
					t.Fatalf("run_once must trigger exactly once: %d", e.trig.count())
				}
			}
			e.expectNoFire()
		})
	}
	// Within the grace period a late fire is not "missed".
	e := newEnv(t, start, func(c *Config) { c.MisfireGrace = time.Minute })
	e.run()
	_, _ = e.s.Add(context.Background(), Schedule{ID: "g", WorkflowID: "wf", Kind: KindInterval, Every: contracts.Duration(time.Hour), Enabled: true})
	e.advanceTo(start.Add(time.Hour + 30*time.Second))
	if f := e.expectFire(); f.MissedCount != 0 || f.RunCount != 1 {
		t.Fatalf("%+v", f)
	}
}

func TestEnableDisableUpdateDelete(t *testing.T) {
	e := newEnv(t, start, nil)
	e.run()
	ctx := context.Background()
	sc, _ := e.s.Add(ctx, Schedule{ID: "x", WorkflowID: "wf", Kind: KindInterval, Every: contracts.Duration(time.Minute), Enabled: true})
	off, err := e.s.SetEnabled(ctx, sc.ID, false)
	if err != nil || off.Enabled || !off.NextRun.IsZero() {
		t.Fatal(off, err)
	}
	e.clk.Set(start.Add(5 * time.Minute))
	e.expectNoFire()
	on, _ := e.s.SetEnabled(ctx, sc.ID, true)
	if !on.NextRun.Equal(start.Add(6 * time.Minute)) {
		t.Fatalf("re-enable next %v", on.NextRun)
	}
	e.advanceTo(start.Add(6 * time.Minute))
	e.expectFire()
	upd := on
	upd.Every = contracts.Duration(time.Hour)
	upd.Name = "hourly"
	got, err := e.s.Update(ctx, upd)
	if err != nil || got.Name != "hourly" || got.RunCount != 1 || !got.CreatedAt.Equal(sc.CreatedAt) {
		t.Fatal(got, err)
	}
	if g, _ := e.s.Get("x"); g.Name != "hourly" {
		t.Fatal("get")
	}
	if len(e.s.List()) != 1 {
		t.Fatal("list")
	}
	if err := e.s.Delete(ctx, "x"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Get("x"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	for _, f := range []func() error{
		func() error { return e.s.Delete(ctx, "x") },
		func() error { _, err := e.s.SetEnabled(ctx, "x", true); return err },
		func() error { _, err := e.s.Update(ctx, upd); return err },
	} {
		if err := f(); !errors.Is(err, ErrNotFound) {
			t.Fatal(err)
		}
	}
	if _, err := e.s.Update(ctx, Schedule{ID: "x"}); err == nil {
		t.Fatal("invalid update")
	}
	if _, err := e.s.Add(ctx, Schedule{ID: "d", WorkflowID: "wf", Kind: KindInterval, Every: contracts.Duration(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Add(ctx, Schedule{ID: "d", WorkflowID: "wf", Kind: KindInterval, Every: contracts.Duration(time.Minute)}); err == nil {
		t.Fatal("duplicate id")
	}
	if a, _ := e.s.Add(ctx, Schedule{WorkflowID: "wf", Kind: KindInterval, Every: contracts.Duration(time.Minute)}); a.ID == "" {
		t.Fatal("generated id")
	}
}

func TestTriggerErrorAndLimits(t *testing.T) {
	e := newEnv(t, start, func(c *Config) { c.MaxSchedules = 1 })
	e.trig.err = errors.New("queue full")
	e.run()
	ctx := context.Background()
	_, _ = e.s.Add(ctx, Schedule{ID: "a", WorkflowID: "wf", Kind: KindInterval, Every: contracts.Duration(time.Minute), Enabled: true})
	if _, err := e.s.Add(ctx, Schedule{ID: "b", WorkflowID: "wf", Kind: KindInterval, Every: contracts.Duration(time.Minute)}); err == nil {
		t.Fatal("limit")
	}
	e.advanceTo(start.Add(time.Minute))
	f := e.expectFire()
	if f.LastError != "queue full" || !f.NextRun.Equal(start.Add(2*time.Minute)) {
		t.Fatalf("%+v", f)
	}
	s := New(Config{})
	if err := s.Run(context.Background()); err == nil {
		t.Fatal("no trigger")
	}
}

func TestEndAtAndStartAt(t *testing.T) {
	sc := Schedule{WorkflowID: "wf", Kind: KindInterval, Every: contracts.Duration(time.Hour), StartAt: start.Add(2 * time.Hour), EndAt: start.Add(4 * time.Hour)}
	got := Preview(&sc, start, 10)
	if len(got) != 3 || !got[0].Equal(start.Add(2*time.Hour)) || !got[2].Equal(start.Add(4*time.Hour)) {
		t.Fatalf("%v", got)
	}
	cr := Schedule{WorkflowID: "wf", Kind: KindCron, Cron: "0 * * * *", StartAt: start.Add(3 * time.Hour)}
	if n := NextAfter(&cr, start); !n.Equal(start.Add(3 * time.Hour)) {
		t.Fatal(n)
	}
	if NextAfter(&Schedule{Kind: KindCron, Cron: "bad"}, start) != (time.Time{}) ||
		NextAfter(&Schedule{Kind: KindInterval}, start) != (time.Time{}) ||
		NextAfter(&Schedule{Kind: KindCron, Cron: "@daily", Timezone: "Nowhere/Zone"}, start) != (time.Time{}) ||
		NextAfter(&Schedule{Kind: KindOnce, At: start}, start) != (time.Time{}) {
		t.Fatal("zero cases")
	}
}

func TestValidateSchedule(t *testing.T) {
	cases := []struct {
		s    Schedule
		want string
	}{
		{Schedule{Kind: KindOnce, At: start}, "workflow_id"},
		{Schedule{WorkflowID: "w", Kind: KindOnce}, "need at"},
		{Schedule{WorkflowID: "w", Kind: KindInterval, Every: contracts.Duration(time.Millisecond)}, "at least 1s"},
		{Schedule{WorkflowID: "w", Kind: KindCron, Cron: "x"}, "cron"},
		{Schedule{WorkflowID: "w", Kind: "weekly"}, "unknown kind"},
		{Schedule{WorkflowID: "w", Kind: KindOnce, At: start, Timezone: "Mars/Base"}, "timezone"},
		{Schedule{WorkflowID: "w", Kind: KindOnce, At: start, MissedPolicy: "panic"}, "missed_policy"},
		{Schedule{WorkflowID: "w", Kind: KindOnce, At: start, Jitter: -1}, "jitter"},
		{Schedule{WorkflowID: "w", Kind: KindOnce, At: start, StartAt: start, EndAt: start}, "end_at"},
	}
	for _, c := range cases {
		err := Validate(&c.s)
		var ce *contracts.Error
		if !errors.As(err, &ce) || ce.Code != contracts.ErrInvalid || !strings.Contains(strings.Join(ce.Details["problems"].([]string), ";"), c.want) {
			t.Fatalf("%+v: %v", c.s, err)
		}
	}
	if err := Validate(&Schedule{WorkflowID: "w", Kind: KindCron, Cron: "@daily", Timezone: "Europe/Stockholm", MissedPolicy: MissedRunOnce}); err != nil {
		t.Fatal(err)
	}
}

type errStore struct {
	*MemoryStore
	err error
}

func (e errStore) SaveSchedule(ctx context.Context, s Schedule) error    { return e.err }
func (e errStore) DeleteSchedule(ctx context.Context, id string) error   { return e.err }
func (e errStore) ListSchedules(ctx context.Context) ([]Schedule, error) { return nil, e.err }

func TestStoreErrors(t *testing.T) {
	es := errStore{NewMemoryStore(), errors.New("disk")}
	s := New(Config{Store: es, Trigger: newTrigger()})
	ctx := context.Background()
	if err := s.Load(ctx); err == nil {
		t.Fatal("load")
	}
	good := Schedule{ID: "a", WorkflowID: "w", Kind: KindInterval, Every: contracts.Duration(time.Minute)}
	if _, err := s.Add(ctx, good); err == nil {
		t.Fatal("add")
	}
	s.byID["a"] = &good
	if _, err := s.Update(ctx, good); err == nil {
		t.Fatal("update")
	}
	if _, err := s.SetEnabled(ctx, "a", true); err == nil {
		t.Fatal("enable")
	}
	if err := s.Delete(ctx, "a"); err == nil {
		t.Fatal("delete")
	}
	// fire with failing store logs but continues
	e := newEnv(t, start, func(c *Config) { c.Store = errStore{NewMemoryStore(), nil} })
	e.s.cfg.Store = es
	e.s.byID["z"] = &Schedule{ID: "z", WorkflowID: "w", Kind: KindInterval, Every: contracts.Duration(time.Minute), Enabled: true,
		NextRun: start, NextFire: start, CreatedAt: start}
	e.s.fireDue(ctx)
	if f := e.expectFire(); f.RunCount != 1 {
		t.Fatal(f)
	}
	ms := NewMemoryStore()
	_ = ms.SaveSchedule(ctx, Schedule{ID: "b"})
	_ = ms.SaveSchedule(ctx, Schedule{ID: "a"})
	l, _ := ms.ListSchedules(ctx)
	if l[0].ID != "a" {
		t.Fatal("sorted")
	}
	_ = ms.DeleteSchedule(ctx, "a")
	if l, _ := ms.ListSchedules(ctx); len(l) != 1 {
		t.Fatal("delete")
	}
}

func TestConcurrentEditDuringFire(t *testing.T) {
	// A schedule edited while its trigger runs keeps the edit.
	var s *Scheduler
	trig := &blockingTrigger{entered: make(chan struct{}), release: make(chan struct{})}
	clk := clock.NewFake(start)
	s = New(Config{Trigger: trig, Clock: clk})
	ctx := context.Background()
	sc, _ := s.Add(ctx, Schedule{ID: "a", WorkflowID: "w", Kind: KindInterval, Every: contracts.Duration(time.Minute), Enabled: true})
	clk.Set(sc.NextFire)
	done := make(chan struct{})
	go func() { s.fireDue(ctx); close(done) }()
	<-trig.entered
	upd := sc
	upd.Name = "edited"
	if _, err := s.Update(ctx, upd); err != nil {
		t.Fatal(err)
	}
	close(trig.release)
	<-done
	if g, _ := s.Get("a"); g.Name != "edited" || g.RunCount != 0 {
		t.Fatalf("%+v", g)
	}
}

type blockingTrigger struct{ entered, release chan struct{} }

func (b *blockingTrigger) TriggerWorkflow(ctx context.Context, req TriggerRequest) (string, error) {
	close(b.entered)
	<-b.release
	return "r", nil
}

func TestDefaultRandAndIDs(t *testing.T) {
	s := New(Config{})
	for i := 0; i < 20; i++ {
		if v := s.cfg.Rand(10); v < 0 || v >= 10 {
			t.Fatal(v)
		}
	}
	if newID() == newID() {
		t.Fatal("ids")
	}
}
