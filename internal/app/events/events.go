// Package events is the system event service (§40, §76): publish
// contracts.Event, query by range/filters/text, and live filtered
// subscriptions with bounded, drop-on-overflow channels.
package events

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Severity levels in ascending order.
var severityRank = map[string]int{
	"debug": 0, "info": 1, "notice": 2, "warning": 3, "error": 4, "critical": 5,
}

// SeverityRank returns the numeric rank of a severity (unknown = info).
func SeverityRank(s string) int {
	if r, ok := severityRank[strings.ToLower(s)]; ok {
		return r
	}
	return 1
}

// ValidSeverity reports whether s is one of the defined severities.
func ValidSeverity(s string) bool { _, ok := severityRank[s]; return ok }

// Publisher is the narrow interface producers depend on.
type Publisher interface {
	Publish(ctx context.Context, ev contracts.Event) (contracts.Event, error)
}

// Subscriber is the narrow interface live consumers depend on.
type Subscriber interface {
	Subscribe(f Filter, buffer int) (*Subscription, error)
}

// EventStore is the full event service contract. A SQLite-backed
// implementation can replace MemStore without changing callers.
type EventStore interface {
	Publisher
	Subscriber
	Get(ctx context.Context, id string) (contracts.Event, error)
	Query(ctx context.Context, q Query) (contracts.Page[contracts.Event], error)
	Prune(ctx context.Context, olderThan time.Time) (int, error)
}

// Filter selects events. Empty fields match everything.
type Filter struct {
	Categories  []string           `json:"categories,omitempty"`
	Types       []string           `json:"types,omitempty"` // exact, or prefix when ending in "*"
	MinSeverity string             `json:"min_severity,omitempty"`
	SessionID   string             `json:"session_id,omitempty"`
	AdapterID   string             `json:"adapter_id,omitempty"`
	DeviceID    string             `json:"device_id,omitempty"`
	Sources     []contracts.Source `json:"sources,omitempty"`
	Text        string             `json:"text,omitempty"` // case-insensitive substring of message/type
}

// Match reports whether ev passes the filter.
func (f Filter) Match(ev contracts.Event) bool {
	if len(f.Categories) > 0 && !contains(f.Categories, ev.Category) {
		return false
	}
	if len(f.Types) > 0 {
		ok := false
		for _, t := range f.Types {
			if strings.HasSuffix(t, "*") && strings.HasPrefix(ev.Type, strings.TrimSuffix(t, "*")) || t == ev.Type {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if f.MinSeverity != "" && SeverityRank(ev.Severity) < SeverityRank(f.MinSeverity) {
		return false
	}
	if f.SessionID != "" && f.SessionID != ev.SessionID {
		return false
	}
	if f.AdapterID != "" && f.AdapterID != ev.AdapterID {
		return false
	}
	if f.DeviceID != "" && f.DeviceID != ev.DeviceID {
		return false
	}
	if len(f.Sources) > 0 {
		ok := false
		for _, s := range f.Sources {
			if s == ev.Source {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	if f.Text != "" {
		t := strings.ToLower(f.Text)
		if !strings.Contains(strings.ToLower(ev.Message), t) && !strings.Contains(strings.ToLower(ev.Type), t) {
			return false
		}
	}
	return true
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// Query is a range/filter query. Results are ordered by ID (= publish
// order) ascending, or descending when Desc is set.
type Query struct {
	Filter
	From   time.Time // inclusive; zero = unbounded
	To     time.Time // exclusive; zero = unbounded
	Since  string    // only IDs strictly after this one (asc) / before (desc)
	Limit  int       // default 100, max 1000
	Desc   bool
	Cursor string // opaque NextCursor from a previous page
}

// FormatID renders the sortable event ID for a sequence number.
func FormatID(seq uint64) string { return fmt.Sprintf("ev_%016x", seq) }

// ParseID returns the sequence number of an event ID.
func ParseID(id string) (uint64, bool) {
	if !strings.HasPrefix(id, "ev_") {
		return 0, false
	}
	n, err := strconv.ParseUint(id[3:], 16, 64)
	return n, err == nil
}

// Clock lets tests control time.
type Clock func() time.Time

// Options configure a MemStore.
type Options struct {
	Capacity       int           // max events retained in memory (default 10000)
	MaxAge         time.Duration // events older than this are pruned on publish (0 = keep)
	MaxSubscribers int           // default 64
	// OnEvict is the retention hook: called (outside locks, synchronously on
	// the publishing goroutine) with events dropped by capacity or age, so a
	// durable archive can persist them. Must be fast.
	OnEvict func([]contracts.Event)
	Now     Clock
}

// MemStore is a bounded in-memory EventStore (ring buffer).
type MemStore struct {
	opts Options

	mu   sync.RWMutex
	ring []contracts.Event // circular
	head int               // index of oldest
	n    int
	seq  uint64

	subMu sync.Mutex
	subs  map[*Subscription]struct{}

	published atomic.Uint64
	dropped   atomic.Uint64
}

// NewMemStore creates a bounded in-memory store.
func NewMemStore(o Options) *MemStore {
	if o.Capacity <= 0 {
		o.Capacity = 10000
	}
	if o.MaxSubscribers <= 0 {
		o.MaxSubscribers = 64
	}
	if o.Now == nil {
		o.Now = contracts.Now
	}
	return &MemStore{opts: o, ring: make([]contracts.Event, o.Capacity), subs: map[*Subscription]struct{}{}}
}

// Stats are store counters.
type Stats struct {
	Stored      int    `json:"stored"`
	Capacity    int    `json:"capacity"`
	Published   uint64 `json:"published"`
	Subscribers int    `json:"subscribers"`
	Dropped     uint64 `json:"dropped"` // total deliveries dropped across subscribers
}

// Stats returns counters.
func (s *MemStore) Stats() Stats {
	s.mu.RLock()
	n := s.n
	s.mu.RUnlock()
	s.subMu.Lock()
	ns := len(s.subs)
	s.subMu.Unlock()
	return Stats{Stored: n, Capacity: s.opts.Capacity, Published: s.published.Load(), Subscribers: ns, Dropped: s.dropped.Load()}
}

// Publish assigns ID/TS (when empty), stores and fans out the event. It
// never blocks on subscribers.
func (s *MemStore) Publish(_ context.Context, ev contracts.Event) (contracts.Event, error) {
	if ev.Type == "" {
		return ev, contracts.Errf(contracts.ErrInvalid, "event type required")
	}
	if ev.Severity == "" {
		ev.Severity = "info"
	}
	if !ValidSeverity(ev.Severity) {
		return ev, contracts.Errf(contracts.ErrInvalid, "invalid severity "+ev.Severity)
	}
	now := s.opts.Now().UTC()
	if ev.TS.IsZero() {
		ev.TS = now
	}
	ev.TS = ev.TS.UTC()
	var evicted []contracts.Event
	s.mu.Lock()
	s.seq++
	ev.ID = FormatID(s.seq)
	if s.n == len(s.ring) {
		evicted = append(evicted, s.ring[s.head])
		s.ring[s.head] = contracts.Event{}
		s.head = (s.head + 1) % len(s.ring)
		s.n--
	}
	s.ring[(s.head+s.n)%len(s.ring)] = ev
	s.n++
	if s.opts.MaxAge > 0 {
		evicted = append(evicted, s.pruneLocked(now.Add(-s.opts.MaxAge))...)
	}
	s.mu.Unlock()
	s.published.Add(1)
	if len(evicted) > 0 && s.opts.OnEvict != nil {
		s.opts.OnEvict(evicted)
	}
	s.fanout(ev)
	return ev, nil
}

// pruneLocked removes events with TS < cutoff from the oldest end.
// Events are mostly time-ordered; pruning stops at the first newer one.
func (s *MemStore) pruneLocked(cutoff time.Time) []contracts.Event {
	var out []contracts.Event
	for s.n > 0 && s.ring[s.head].TS.Before(cutoff) {
		out = append(out, s.ring[s.head])
		s.ring[s.head] = contracts.Event{}
		s.head = (s.head + 1) % len(s.ring)
		s.n--
	}
	return out
}

// Prune drops events older than cutoff (retention hook entry point).
func (s *MemStore) Prune(_ context.Context, olderThan time.Time) (int, error) {
	s.mu.Lock()
	ev := s.pruneLocked(olderThan)
	s.mu.Unlock()
	if len(ev) > 0 && s.opts.OnEvict != nil {
		s.opts.OnEvict(ev)
	}
	return len(ev), nil
}

// Get returns one event by ID.
func (s *MemStore) Get(_ context.Context, id string) (contracts.Event, error) {
	seq, ok := ParseID(id)
	if !ok {
		return contracts.Event{}, contracts.Errf(contracts.ErrNotFound, "event not found")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.n > 0 {
		first, _ := ParseID(s.ring[s.head].ID)
		if seq >= first && seq < first+uint64(s.n) {
			return s.ring[(s.head+int(seq-first))%len(s.ring)], nil
		}
	}
	return contracts.Event{}, contracts.Errf(contracts.ErrNotFound, "event not found")
}

// Query returns a page of matching events.
func (s *MemStore) Query(_ context.Context, q Query) (contracts.Page[contracts.Event], error) {
	if q.Limit <= 0 {
		q.Limit = 100
	}
	if q.Limit > 1000 {
		q.Limit = 1000
	}
	if q.MinSeverity != "" && !ValidSeverity(q.MinSeverity) {
		return contracts.Page[contracts.Event]{}, contracts.Errf(contracts.ErrInvalid, "invalid min_severity")
	}
	var bound uint64
	hasBound := false
	for _, id := range []string{q.Since, q.Cursor} {
		if id == "" {
			continue
		}
		b, ok := ParseID(id)
		if !ok {
			return contracts.Page[contracts.Event]{}, contracts.Errf(contracts.ErrInvalid, "invalid since/cursor")
		}
		if !hasBound || (!q.Desc && b > bound) || (q.Desc && b < bound) {
			bound = b
		}
		hasBound = true
	}
	page := contracts.Page[contracts.Event]{Items: []contracts.Event{}}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := 0; i < s.n; i++ {
		idx := i
		if q.Desc {
			idx = s.n - 1 - i
		}
		ev := s.ring[(s.head+idx)%len(s.ring)]
		seq, _ := ParseID(ev.ID)
		if hasBound && ((!q.Desc && seq <= bound) || (q.Desc && seq >= bound)) {
			continue
		}
		if !q.From.IsZero() && ev.TS.Before(q.From) {
			continue
		}
		if !q.To.IsZero() && !ev.TS.Before(q.To) {
			continue
		}
		if !q.Filter.Match(ev) {
			continue
		}
		if len(page.Items) == q.Limit {
			page.NextCursor = page.Items[len(page.Items)-1].ID
			break
		}
		page.Items = append(page.Items, cloneEvent(ev))
	}
	return page, nil
}

func cloneEvent(ev contracts.Event) contracts.Event {
	if ev.Data != nil {
		d := make(map[string]any, len(ev.Data))
		for k, v := range ev.Data {
			d[k] = v
		}
		ev.Data = d
	}
	return ev
}

// Subscription is a live filtered event feed. A consumer that does not keep
// up loses events (counted in Dropped); the publisher never blocks.
type Subscription struct {
	store   *MemStore
	filter  Filter
	ch      chan contracts.Event
	dropped atomic.Uint64
	once    sync.Once
	mu      sync.Mutex // guards closed vs. send
	closed  bool
}

// Subscribe registers a live subscription with a bounded buffer (default 64,
// max 4096).
func (s *MemStore) Subscribe(f Filter, buffer int) (*Subscription, error) {
	if buffer <= 0 {
		buffer = 64
	}
	if buffer > 4096 {
		buffer = 4096
	}
	sub := &Subscription{store: s, filter: f, ch: make(chan contracts.Event, buffer)}
	s.subMu.Lock()
	defer s.subMu.Unlock()
	if len(s.subs) >= s.opts.MaxSubscribers {
		return nil, contracts.Errf(contracts.ErrResourceLimit, "too many event subscribers")
	}
	s.subs[sub] = struct{}{}
	return sub, nil
}

// Fanout delivers ev to matching live subscribers without storing it or
// assigning an ID. It never blocks. Durable stores (internal/app/dbstore)
// use a MemStore as their subscription hub through it.
func (s *MemStore) Fanout(ev contracts.Event) { s.fanout(ev) }

func (s *MemStore) fanout(ev contracts.Event) {
	s.subMu.Lock()
	defer s.subMu.Unlock()
	for sub := range s.subs {
		if !sub.filter.Match(ev) {
			continue
		}
		sub.mu.Lock()
		if !sub.closed {
			select {
			case sub.ch <- cloneEvent(ev):
			default:
				sub.dropped.Add(1)
				s.dropped.Add(1)
			}
		}
		sub.mu.Unlock()
	}
}

// C is the delivery channel; it is closed by Close.
func (sub *Subscription) C() <-chan contracts.Event { return sub.ch }

// Dropped returns how many events this subscriber missed.
func (sub *Subscription) Dropped() uint64 { return sub.dropped.Load() }

// Close unregisters the subscription and closes its channel.
func (sub *Subscription) Close() {
	sub.once.Do(func() {
		sub.store.subMu.Lock()
		delete(sub.store.subs, sub)
		sub.store.subMu.Unlock()
		sub.mu.Lock()
		sub.closed = true
		close(sub.ch)
		sub.mu.Unlock()
	})
}
