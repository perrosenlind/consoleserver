// Package schedule triggers workflow runs once, at intervals, or by cron
// expression (§38). Schedules are stored in UTC and evaluated in their IANA
// time zone; they can be enabled/disabled without deletion.
//
// Missed runs (the process was down or the clock jumped past an activation
// by more than MisfireGrace): policy "skip" drops them, "run_once" fires a
// single catch-up run (TriggerRequest.Missed=true) no matter how many were
// missed. Optional jitter delays each activation by a uniformly random
// amount in [0, jitter).
package schedule

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"sort"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/workflow/clock"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Kind of schedule.
type Kind string

const (
	KindOnce     Kind = "once"
	KindInterval Kind = "interval"
	KindCron     Kind = "cron"
)

// MissedPolicy decides what happens to activations missed while down.
type MissedPolicy string

const (
	MissedSkip    MissedPolicy = "skip"
	MissedRunOnce MissedPolicy = "run_once"
)

// Schedule is a persisted schedule definition plus its runtime state.
type Schedule struct {
	ID           string             `json:"id"`
	Name         string             `json:"name"`
	WorkflowID   string             `json:"workflow_id"`
	Inputs       map[string]any     `json:"inputs,omitempty"`
	Enabled      bool               `json:"enabled"`
	Kind         Kind               `json:"kind"`
	At           time.Time          `json:"at,omitempty"`    // once
	Every        contracts.Duration `json:"every,omitempty"` // interval
	Cron         string             `json:"cron,omitempty"`  // cron
	Timezone     string             `json:"timezone,omitempty"`
	StartAt      time.Time          `json:"start_at,omitempty"` // interval anchor / earliest activation
	EndAt        time.Time          `json:"end_at,omitempty"`   // no activations after this
	MissedPolicy MissedPolicy       `json:"missed_policy,omitempty"`
	Jitter       contracts.Duration `json:"jitter,omitempty"`

	NextRun     time.Time `json:"next_run,omitempty"`  // nominal next activation (UTC); zero = none
	NextFire    time.Time `json:"next_fire,omitempty"` // NextRun + jitter
	LastRun     time.Time `json:"last_run,omitempty"`
	LastRunID   string    `json:"last_run_id,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	RunCount    int       `json:"run_count"`
	MissedCount int       `json:"missed_count"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Config for a Scheduler.
type Config struct {
	Store        Store // default in-memory
	Trigger      Trigger
	Clock        clock.Clock
	Logger       *slog.Logger
	MisfireGrace time.Duration                             // default 1m
	MaxSchedules int                                       // default 1000
	Rand         func(n int64) int64                       // returns [0,n); default crypto/rand
	OnFire       func(s Schedule, runID string, err error) // optional hook (tests/metrics)
}

// Scheduler fires schedules. Run must be called to start it.
type Scheduler struct {
	cfg  Config
	clk  clock.Clock
	log  *slog.Logger
	mu   sync.Mutex
	byID map[string]*Schedule
	wake chan struct{}
}

// ErrNotFound is returned for unknown schedule ids.
var ErrNotFound = contracts.Errf(contracts.ErrNotFound, "schedule not found")

// New creates a scheduler; call Load then Run.
func New(cfg Config) *Scheduler {
	if cfg.Store == nil {
		cfg.Store = NewMemoryStore()
	}
	if cfg.MisfireGrace <= 0 {
		cfg.MisfireGrace = time.Minute
	}
	if cfg.MaxSchedules <= 0 {
		cfg.MaxSchedules = 1000
	}
	if cfg.Rand == nil {
		cfg.Rand = func(n int64) int64 {
			v, err := rand.Int(rand.Reader, big.NewInt(n))
			if err != nil {
				return 0
			}
			return v.Int64()
		}
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Scheduler{cfg: cfg, clk: clock.Or(cfg.Clock), log: log.With("component", "schedule"),
		byID: map[string]*Schedule{}, wake: make(chan struct{}, 1)}
}

// Load reads schedules from the store. Enabled schedules without a next run
// get one computed from now; existing NextRun values are kept so missed
// activations are detected by Run.
func (s *Scheduler) Load(ctx context.Context) error {
	list, err := s.cfg.Store.ListSchedules(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clk.Now()
	for i := range list {
		sc := list[i]
		if sc.Enabled && sc.NextRun.IsZero() {
			s.schedule(&sc, now, true)
		}
		s.byID[sc.ID] = &sc
	}
	return nil
}

func newID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Validate checks a schedule definition.
func Validate(sc *Schedule) error {
	var probs []string
	if sc.WorkflowID == "" {
		probs = append(probs, "workflow_id is required")
	}
	if _, err := time.LoadLocation(tzName(sc.Timezone)); err != nil {
		probs = append(probs, fmt.Sprintf("bad timezone %q", sc.Timezone))
	}
	switch sc.Kind {
	case KindOnce:
		if sc.At.IsZero() {
			probs = append(probs, "once schedules need at")
		}
	case KindInterval:
		if time.Duration(sc.Every) < time.Second {
			probs = append(probs, "interval must be at least 1s")
		}
	case KindCron:
		if _, err := ParseCron(sc.Cron); err != nil {
			probs = append(probs, err.Error())
		}
	default:
		probs = append(probs, fmt.Sprintf("unknown kind %q", sc.Kind))
	}
	switch sc.MissedPolicy {
	case "", MissedSkip, MissedRunOnce:
	default:
		probs = append(probs, fmt.Sprintf("bad missed_policy %q", sc.MissedPolicy))
	}
	if sc.Jitter < 0 {
		probs = append(probs, "negative jitter")
	}
	if !sc.EndAt.IsZero() && !sc.StartAt.IsZero() && !sc.EndAt.After(sc.StartAt) {
		probs = append(probs, "end_at must be after start_at")
	}
	if len(probs) > 0 {
		e := contracts.Errf(contracts.ErrInvalid, "invalid schedule")
		e.Details = map[string]any{"problems": probs}
		return e
	}
	return nil
}

func tzName(tz string) string {
	if tz == "" {
		return "UTC"
	}
	return tz
}

// NextAfter returns the nominal activation strictly after t (UTC), or zero.
func NextAfter(sc *Schedule, t time.Time) time.Time {
	loc, err := time.LoadLocation(tzName(sc.Timezone))
	if err != nil {
		return time.Time{}
	}
	if !sc.StartAt.IsZero() && t.Before(sc.StartAt) && sc.Kind != KindInterval {
		t = sc.StartAt.Add(-time.Nanosecond)
	}
	var next time.Time
	switch sc.Kind {
	case KindOnce:
		if sc.At.After(t) {
			next = sc.At.UTC()
		}
	case KindInterval:
		every := time.Duration(sc.Every)
		if every <= 0 {
			return time.Time{}
		}
		anchor := sc.StartAt
		if anchor.IsZero() {
			anchor = sc.CreatedAt
		}
		if t.Before(anchor) {
			next = anchor.UTC()
		} else {
			k := t.Sub(anchor)/every + 1
			next = anchor.Add(k * every).UTC()
		}
	case KindCron:
		c, err := ParseCron(sc.Cron)
		if err != nil {
			return time.Time{}
		}
		next = c.Next(t, loc)
	}
	if !sc.EndAt.IsZero() && next.After(sc.EndAt) {
		return time.Time{}
	}
	return next
}

// Preview returns the next n nominal activations after `from`.
func Preview(sc *Schedule, from time.Time, n int) []time.Time {
	var out []time.Time
	t := from
	for i := 0; i < n && i < 1000; i++ {
		t = NextAfter(sc, t)
		if t.IsZero() {
			break
		}
		out = append(out, t)
	}
	return out
}

// schedule sets NextRun/NextFire to the first activation after `after`
// (inclusive of `after` itself when inclusive is true).
func (s *Scheduler) schedule(sc *Schedule, after time.Time, inclusive bool) {
	if inclusive {
		after = after.Add(-time.Nanosecond)
	}
	sc.NextRun = NextAfter(sc, after)
	sc.NextFire = sc.NextRun
	if !sc.NextRun.IsZero() && sc.Jitter > 0 {
		sc.NextFire = sc.NextRun.Add(time.Duration(s.cfg.Rand(int64(sc.Jitter))))
	}
}

// Add validates and stores a new schedule.
func (s *Scheduler) Add(ctx context.Context, sc Schedule) (Schedule, error) {
	if err := Validate(&sc); err != nil {
		return Schedule{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.byID) >= s.cfg.MaxSchedules {
		return Schedule{}, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("at most %d schedules", s.cfg.MaxSchedules))
	}
	now := s.clk.Now()
	if sc.ID == "" {
		sc.ID = newID()
	} else if _, dup := s.byID[sc.ID]; dup {
		return Schedule{}, contracts.Errf(contracts.ErrConflict, "schedule id exists")
	}
	sc.At, sc.StartAt, sc.EndAt = sc.At.UTC(), sc.StartAt.UTC(), sc.EndAt.UTC()
	sc.CreatedAt, sc.UpdatedAt = now, now
	sc.NextRun, sc.NextFire, sc.RunCount, sc.MissedCount = time.Time{}, time.Time{}, 0, 0
	if sc.Enabled {
		s.schedule(&sc, now, false)
	}
	if err := s.cfg.Store.SaveSchedule(ctx, sc); err != nil {
		return Schedule{}, err
	}
	s.byID[sc.ID] = &sc
	s.poke()
	return sc, nil
}

// Update replaces a schedule's definition (runtime counters are kept).
func (s *Scheduler) Update(ctx context.Context, sc Schedule) (Schedule, error) {
	if err := Validate(&sc); err != nil {
		return Schedule{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, ok := s.byID[sc.ID]
	if !ok {
		return Schedule{}, ErrNotFound
	}
	now := s.clk.Now()
	sc.At, sc.StartAt, sc.EndAt = sc.At.UTC(), sc.StartAt.UTC(), sc.EndAt.UTC()
	sc.CreatedAt, sc.UpdatedAt = old.CreatedAt, now
	sc.RunCount, sc.MissedCount, sc.LastRun, sc.LastRunID, sc.LastError = old.RunCount, old.MissedCount, old.LastRun, old.LastRunID, old.LastError
	sc.NextRun, sc.NextFire = time.Time{}, time.Time{}
	if sc.Enabled {
		s.schedule(&sc, now, false)
	}
	if err := s.cfg.Store.SaveSchedule(ctx, sc); err != nil {
		return Schedule{}, err
	}
	s.byID[sc.ID] = &sc
	s.poke()
	return sc, nil
}

// SetEnabled enables or disables a schedule without deleting it. Enabling
// computes the next activation from now (missed ones are not replayed).
func (s *Scheduler) SetEnabled(ctx context.Context, id string, on bool) (Schedule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, ok := s.byID[id]
	if !ok {
		return Schedule{}, ErrNotFound
	}
	c := *sc
	c.Enabled = on
	c.UpdatedAt = s.clk.Now()
	c.NextRun, c.NextFire = time.Time{}, time.Time{}
	if on {
		s.schedule(&c, c.UpdatedAt, false)
	}
	if err := s.cfg.Store.SaveSchedule(ctx, c); err != nil {
		return Schedule{}, err
	}
	*sc = c
	s.poke()
	return c, nil
}

// Delete removes a schedule.
func (s *Scheduler) Delete(ctx context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byID[id]; !ok {
		return ErrNotFound
	}
	if err := s.cfg.Store.DeleteSchedule(ctx, id); err != nil {
		return err
	}
	delete(s.byID, id)
	s.poke()
	return nil
}

// Get returns a schedule.
func (s *Scheduler) Get(id string) (Schedule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sc, ok := s.byID[id]
	if !ok {
		return Schedule{}, ErrNotFound
	}
	return *sc, nil
}

// List returns all schedules sorted by id.
func (s *Scheduler) List() []Schedule {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Schedule, 0, len(s.byID))
	for _, sc := range s.byID {
		out = append(out, *sc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Scheduler) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run fires due schedules until ctx is cancelled.
func (s *Scheduler) Run(ctx context.Context) error {
	if s.cfg.Trigger == nil {
		return errors.New("schedule: no trigger configured")
	}
	for {
		s.fireDue(ctx)
		var tc <-chan time.Time
		var timer clock.Timer
		if next := s.earliest(); !next.IsZero() {
			timer = s.clk.NewTimer(next.Sub(s.clk.Now()))
			tc = timer.C()
		}
		select {
		case <-ctx.Done():
			if timer != nil {
				timer.Stop()
			}
			return ctx.Err()
		case <-tc:
		case <-s.wake:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (s *Scheduler) earliest() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	var e time.Time
	for _, sc := range s.byID {
		if sc.Enabled && !sc.NextFire.IsZero() && (e.IsZero() || sc.NextFire.Before(e)) {
			e = sc.NextFire
		}
	}
	return e
}

type firing struct {
	sc      Schedule
	nominal time.Time
	missed  bool
	skip    bool
}

func (s *Scheduler) fireDue(ctx context.Context) {
	now := s.clk.Now()
	s.mu.Lock()
	var due []firing
	for _, sc := range s.byID {
		if !sc.Enabled || sc.NextFire.IsZero() || sc.NextFire.After(now) {
			continue
		}
		f := firing{sc: *sc, nominal: sc.NextRun}
		if now.Sub(sc.NextFire) > s.cfg.MisfireGrace {
			f.missed = true
			f.skip = sc.MissedPolicy != MissedRunOnce
		}
		due = append(due, f)
	}
	s.mu.Unlock()
	sort.Slice(due, func(i, j int) bool {
		if !due[i].sc.NextFire.Equal(due[j].sc.NextFire) {
			return due[i].sc.NextFire.Before(due[j].sc.NextFire)
		}
		return due[i].sc.ID < due[j].sc.ID
	})
	for _, f := range due {
		var runID string
		var err error
		if !f.skip {
			runID, err = s.cfg.Trigger.TriggerWorkflow(ctx, TriggerRequest{ScheduleID: f.sc.ID, WorkflowID: f.sc.WorkflowID,
				Inputs: f.sc.Inputs, ScheduledFor: f.nominal, Missed: f.missed})
			if err != nil {
				s.log.Warn("scheduled trigger failed", "schedule_id", f.sc.ID, "err", err)
			}
		}
		s.mu.Lock()
		cur, ok := s.byID[f.sc.ID]
		if ok && cur.UpdatedAt.Equal(f.sc.UpdatedAt) && cur.NextRun.Equal(f.sc.NextRun) {
			if f.skip {
				cur.MissedCount++
			} else {
				cur.RunCount++
				cur.LastRun, cur.LastRunID, cur.LastError = now, runID, ""
				if f.missed {
					cur.MissedCount++
				}
				if err != nil {
					cur.LastError = err.Error()
				}
			}
			// Next activation: after the nominal time, but never in the past.
			after := f.nominal
			if f.missed || !NextAfter(cur, after).After(now) {
				after = now
			}
			s.schedule(cur, after, false)
			if cur.NextRun.IsZero() && cur.Kind == KindOnce {
				cur.Enabled = false
			}
			if serr := s.cfg.Store.SaveSchedule(ctx, *cur); serr != nil {
				s.log.Error("persist schedule", "schedule_id", cur.ID, "err", serr)
			}
		}
		snap := f.sc
		if ok {
			snap = *cur
		}
		s.mu.Unlock()
		if s.cfg.OnFire != nil {
			s.cfg.OnFire(snap, runID, err)
		}
	}
}

// MemoryStore is an in-memory Store.
type MemoryStore struct {
	mu sync.Mutex
	m  map[string]Schedule
}

// NewMemoryStore returns an empty store.
func NewMemoryStore() *MemoryStore { return &MemoryStore{m: map[string]Schedule{}} }

func (m *MemoryStore) ListSchedules(ctx context.Context) ([]Schedule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Schedule, 0, len(m.m))
	for _, s := range m.m {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (m *MemoryStore) SaveSchedule(ctx context.Context, s Schedule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.m[s.ID] = s
	return nil
}

func (m *MemoryStore) DeleteSchedule(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.m, id)
	return nil
}
