package risk

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// EventSink receives audit events. Emit must never block (drop instead).
type EventSink interface {
	Emit(e contracts.Event)
}

// ChanSink is a bounded, non-blocking EventSink: events beyond capacity are
// dropped and counted.
type ChanSink struct {
	C       chan contracts.Event
	dropped atomic.Uint64
}

// NewChanSink returns a sink with a buffer of n (min 1).
func NewChanSink(n int) *ChanSink {
	if n < 1 {
		n = 1
	}
	return &ChanSink{C: make(chan contracts.Event, n)}
}

// Emit implements EventSink.
func (s *ChanSink) Emit(e contracts.Event) {
	select {
	case s.C <- e:
	default:
		s.dropped.Add(1)
	}
}

// Dropped returns the number of dropped events.
func (s *ChanSink) Dropped() uint64 { return s.dropped.Load() }

// ListFilter selects approvals in List. Zero fields match all.
type ListFilter struct {
	State     contracts.ApprovalState
	SessionID string
	Source    contracts.Source
	Limit     int // 0 = no limit
}

// Store is the approval queue (§44). Implementations must be safe for
// concurrent use. List returns approvals in creation order (oldest first).
type Store interface {
	// Create stores a new pending approval. ID, CreatedAt, State are
	// assigned; ExpiresAt defaults to CreatedAt + the store TTL.
	Create(ctx context.Context, a contracts.Approval) (contracts.Approval, error)
	Get(ctx context.Context, id string) (contracts.Approval, error)
	List(ctx context.Context, f ListFilter) ([]contracts.Approval, error)
	Approve(ctx context.Context, id, decidedBy string) (contracts.Approval, error)
	Deny(ctx context.Context, id, decidedBy string) (contracts.Approval, error)
	// ExpireDue marks every pending approval past ExpiresAt expired.
	ExpireDue(ctx context.Context) ([]contracts.Approval, error)
	// Wait blocks until the approval is no longer pending (or ctx ends) and
	// returns its final state.
	Wait(ctx context.Context, id string) (contracts.Approval, error)
	// Subscribe registers fn to be called synchronously, outside store
	// locks, exactly once per approval when it leaves pending. Decisions on
	// different approvals made concurrently may notify concurrently. fn may
	// call back into the store.
	Subscribe(fn func(contracts.Approval)) (cancel func())
}

// MemStore limits and defaults.
const (
	DefaultApprovalTTL = 10 * time.Minute
	DefaultMaxPending  = 256
	DefaultMaxHistory  = 1024
)

// MemConfig configures a MemStore.
type MemConfig struct {
	TTL        time.Duration    // default DefaultApprovalTTL
	MaxPending int              // default DefaultMaxPending; Create beyond → resource_limit
	MaxHistory int              // decided approvals kept; oldest dropped
	Clock      func() time.Time // default contracts.Now
	Events     EventSink        // optional
}

type memEntry struct {
	a    contracts.Approval
	seq  uint64
	done chan struct{} // closed when decided
}

// MemStore is an in-memory bounded Store.
type MemStore struct {
	cfg MemConfig

	mu      sync.Mutex
	seq     uint64
	byID    map[string]*memEntry
	pending int
	decided []string // decided ids, oldest first (bounded by MaxHistory)
	subs    map[uint64]func(contracts.Approval)
	subSeq  uint64
}

// NewMemStore returns an in-memory approval store.
func NewMemStore(cfg MemConfig) *MemStore {
	if cfg.TTL <= 0 {
		cfg.TTL = DefaultApprovalTTL
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = DefaultMaxPending
	}
	if cfg.MaxHistory <= 0 {
		cfg.MaxHistory = DefaultMaxHistory
	}
	if cfg.Clock == nil {
		cfg.Clock = contracts.Now
	}
	return &MemStore{cfg: cfg, byID: map[string]*memEntry{}, subs: map[uint64]func(contracts.Approval){}}
}

func newID(seq uint64) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("apr-%08d-%s", seq, hex.EncodeToString(b[:]))
}

func copyApproval(a contracts.Approval) contracts.Approval {
	if a.Context != nil {
		c := make(map[string]any, len(a.Context))
		for k, v := range a.Context {
			c[k] = v
		}
		a.Context = c
	}
	return a
}

// Create implements Store.
func (s *MemStore) Create(ctx context.Context, a contracts.Approval) (contracts.Approval, error) {
	if err := ctx.Err(); err != nil {
		return contracts.Approval{}, err
	}
	now := s.cfg.Clock()
	s.mu.Lock()
	expired := s.expireLocked(now)
	if s.pending >= s.cfg.MaxPending {
		s.mu.Unlock()
		s.notify(expired)
		return contracts.Approval{}, contracts.Errf(contracts.ErrResourceLimit, "approval queue full")
	}
	s.seq++
	a = copyApproval(a)
	a.ID = newID(s.seq)
	a.CreatedAt = now
	a.State = contracts.ApprovalPending
	a.DecidedBy = ""
	if a.ExpiresAt.IsZero() || !a.ExpiresAt.After(now) {
		a.ExpiresAt = now.Add(s.cfg.TTL)
	}
	s.byID[a.ID] = &memEntry{a: a, seq: s.seq, done: make(chan struct{})}
	s.pending++
	s.mu.Unlock()
	s.notify(expired)
	s.emit(a, "approval.created", "notice")
	return copyApproval(a), nil
}

// Get implements Store.
func (s *MemStore) Get(ctx context.Context, id string) (contracts.Approval, error) {
	s.mu.Lock()
	expired := s.expireLocked(s.cfg.Clock())
	e, ok := s.byID[id]
	var a contracts.Approval
	if ok {
		a = copyApproval(e.a)
	}
	s.mu.Unlock()
	s.notify(expired)
	if !ok {
		return contracts.Approval{}, contracts.Errf(contracts.ErrNotFound, "approval "+id+" not found")
	}
	return a, nil
}

// List implements Store.
func (s *MemStore) List(ctx context.Context, f ListFilter) ([]contracts.Approval, error) {
	s.mu.Lock()
	expired := s.expireLocked(s.cfg.Clock())
	es := make([]*memEntry, 0, len(s.byID))
	for _, e := range s.byID {
		if f.State != "" && e.a.State != f.State {
			continue
		}
		if f.SessionID != "" && e.a.SessionID != f.SessionID {
			continue
		}
		if f.Source != "" && e.a.Source != f.Source {
			continue
		}
		es = append(es, e)
	}
	sort.Slice(es, func(i, j int) bool { return es[i].seq < es[j].seq })
	if f.Limit > 0 && len(es) > f.Limit {
		es = es[:f.Limit]
	}
	out := make([]contracts.Approval, len(es))
	for i, e := range es {
		out[i] = copyApproval(e.a)
	}
	s.mu.Unlock()
	s.notify(expired)
	return out, nil
}

// Approve implements Store.
func (s *MemStore) Approve(ctx context.Context, id, decidedBy string) (contracts.Approval, error) {
	return s.decide(id, contracts.ApprovalApproved, decidedBy)
}

// Deny implements Store.
func (s *MemStore) Deny(ctx context.Context, id, decidedBy string) (contracts.Approval, error) {
	return s.decide(id, contracts.ApprovalDenied, decidedBy)
}

func (s *MemStore) decide(id string, st contracts.ApprovalState, by string) (contracts.Approval, error) {
	s.mu.Lock()
	expired := s.expireLocked(s.cfg.Clock())
	e, ok := s.byID[id]
	if !ok {
		s.mu.Unlock()
		s.notify(expired)
		return contracts.Approval{}, contracts.Errf(contracts.ErrNotFound, "approval "+id+" not found")
	}
	if e.a.State != contracts.ApprovalPending {
		a := copyApproval(e.a)
		s.mu.Unlock()
		s.notify(expired)
		err := contracts.Errf(contracts.ErrConflict, "approval "+id+" is "+string(a.State))
		err.Details = map[string]any{"state": string(a.State)}
		return a, err
	}
	s.finishLocked(e, st, by)
	a := copyApproval(e.a)
	s.mu.Unlock()
	s.notify(append(expired, a))
	return a, nil
}

// finishLocked moves e out of pending.
func (s *MemStore) finishLocked(e *memEntry, st contracts.ApprovalState, by string) {
	e.a.State = st
	e.a.DecidedBy = by
	s.pending--
	close(e.done)
	s.decided = append(s.decided, e.a.ID)
	for len(s.decided) > s.cfg.MaxHistory {
		delete(s.byID, s.decided[0])
		s.decided = s.decided[1:]
	}
}

// expireLocked expires due pending approvals and returns them.
func (s *MemStore) expireLocked(now time.Time) []contracts.Approval {
	if s.pending == 0 {
		return nil
	}
	var due []*memEntry
	for _, e := range s.byID {
		if e.a.State == contracts.ApprovalPending && !now.Before(e.a.ExpiresAt) {
			due = append(due, e)
		}
	}
	sort.Slice(due, func(i, j int) bool { return due[i].seq < due[j].seq })
	out := make([]contracts.Approval, 0, len(due))
	for _, e := range due {
		s.finishLocked(e, contracts.ApprovalExpired, "system:ttl")
		out = append(out, copyApproval(e.a))
	}
	return out
}

// ExpireDue implements Store.
func (s *MemStore) ExpireDue(ctx context.Context) ([]contracts.Approval, error) {
	s.mu.Lock()
	expired := s.expireLocked(s.cfg.Clock())
	s.mu.Unlock()
	s.notify(expired)
	return expired, nil
}

// Wait implements Store. Expiry is driven by ExpireDue/Run (or any other
// store call); Wait itself does not poll the clock.
func (s *MemStore) Wait(ctx context.Context, id string) (contracts.Approval, error) {
	s.mu.Lock()
	expired := s.expireLocked(s.cfg.Clock())
	e, ok := s.byID[id]
	s.mu.Unlock()
	s.notify(expired)
	if !ok {
		return contracts.Approval{}, contracts.Errf(contracts.ErrNotFound, "approval "+id+" not found")
	}
	select {
	case <-e.done:
		s.mu.Lock()
		a := copyApproval(e.a)
		s.mu.Unlock()
		return a, nil
	case <-ctx.Done():
		return contracts.Approval{}, ctx.Err()
	}
}

// Run expires due approvals every interval until ctx ends.
func (s *MemStore) Run(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			_, _ = s.ExpireDue(ctx)
		}
	}
}

// Subscribe implements Store.
func (s *MemStore) Subscribe(fn func(contracts.Approval)) func() {
	s.mu.Lock()
	s.subSeq++
	id := s.subSeq
	s.subs[id] = fn
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		delete(s.subs, id)
		s.mu.Unlock()
	}
}

// notify calls subscribers and emits events for decided approvals.
func (s *MemStore) notify(as []contracts.Approval) {
	if len(as) == 0 {
		return
	}
	s.mu.Lock()
	ids := make([]uint64, 0, len(s.subs))
	for id := range s.subs {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	fns := make([]func(contracts.Approval), len(ids))
	for i, id := range ids {
		fns[i] = s.subs[id]
	}
	s.mu.Unlock()
	for _, a := range as {
		sev := "notice"
		if a.State != contracts.ApprovalApproved {
			sev = "warning"
		}
		s.emit(a, "approval."+string(a.State), sev)
		for _, fn := range fns {
			fn(copyApproval(a))
		}
	}
}

func (s *MemStore) emit(a contracts.Approval, typ, sev string) {
	if s.cfg.Events == nil {
		return
	}
	s.cfg.Events.Emit(contracts.Event{
		ID:        a.ID + ":" + string(a.State),
		TS:        s.cfg.Clock(),
		Severity:  sev,
		Category:  "risk",
		Type:      typ,
		Message:   fmt.Sprintf("approval %s %s: %s (rule %s)", a.ID, a.State, a.Action, a.RuleID),
		SessionID: a.SessionID,
		DeviceID:  a.DeviceID,
		Source:    a.Source,
		Data:      map[string]any{"approval_id": a.ID, "rule_id": a.RuleID, "decided_by": a.DecidedBy},
	})
}
