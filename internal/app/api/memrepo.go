package api

import (
	"context"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DefaultMemCapacity bounds every in-memory table.
const DefaultMemCapacity = 10000

// memTable is a bounded, mutex-protected map with sorted keyset listing.
type memTable[T any] struct {
	mu   sync.RWMutex
	kind string
	max  int
	m    map[string]T
}

func newMemTable[T any](kind string, max int) *memTable[T] {
	if max <= 0 {
		max = DefaultMemCapacity
	}
	return &memTable[T]{kind: kind, max: max, m: map[string]T{}}
}

func (t *memTable[T]) get(id string) (T, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	v, ok := t.m[id]
	if !ok {
		var zero T
		return zero, notFound(t.kind, id)
	}
	return v, nil
}

func (t *memTable[T]) put(id string, v T, create bool) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	_, exists := t.m[id]
	if create && exists {
		return &contracts.Error{Code: contracts.ErrConflict, Message: t.kind + " already exists", Details: map[string]any{"id": id}}
	}
	if !exists && len(t.m) >= t.max {
		return contracts.Errf(contracts.ErrResourceLimit, t.kind+" table full")
	}
	t.m[id] = v
	return nil
}

func (t *memTable[T]) update(id string, fn func(*T) error) (T, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	v, ok := t.m[id]
	if !ok {
		var zero T
		return zero, notFound(t.kind, id)
	}
	if err := fn(&v); err != nil {
		var zero T
		return zero, err
	}
	t.m[id] = v
	return v, nil
}

func (t *memTable[T]) delete(id string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.m[id]; !ok {
		return notFound(t.kind, id)
	}
	delete(t.m, id)
	return nil
}

func (t *memTable[T]) list(q ListQuery, keep func(T) bool) []T {
	t.mu.RLock()
	defer t.mu.RUnlock()
	ids := make([]string, 0, len(t.m))
	for id := range t.m {
		if id > q.After {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	limit := q.Limit
	if limit <= 0 {
		limit = len(ids)
	}
	out := make([]T, 0, min(limit, len(ids)))
	for _, id := range ids {
		if len(out) >= limit {
			break
		}
		if v := t.m[id]; keep == nil || keep(v) {
			out = append(out, v)
		}
	}
	return out
}

// MemAdapterRepo is an in-memory AdapterRepo (tests, dev).
type MemAdapterRepo struct{ t *memTable[contracts.Adapter] }

// NewMemAdapterRepo returns an empty repo seeded with adapters.
func NewMemAdapterRepo(seed ...contracts.Adapter) *MemAdapterRepo {
	r := &MemAdapterRepo{t: newMemTable[contracts.Adapter]("adapter", 0)}
	for _, a := range seed {
		r.Upsert(a)
	}
	return r
}

// Upsert inserts or replaces an adapter (stands in for the broker writing
// presence fields).
func (r *MemAdapterRepo) Upsert(a contracts.Adapter) {
	if a.ID == "" {
		a.ID = NewID()
	}
	_ = r.t.put(a.ID, a, false)
}

func (r *MemAdapterRepo) ListAdapters(_ context.Context, f AdapterFilter, q ListQuery) ([]contracts.Adapter, error) {
	return r.t.list(q, func(a contracts.Adapter) bool { return f.Configured == nil || a.Configured == *f.Configured }), nil
}

func (r *MemAdapterRepo) GetAdapter(_ context.Context, id string) (contracts.Adapter, error) {
	return r.t.get(id)
}

func (r *MemAdapterRepo) UpdateAdapter(_ context.Context, id string, p AdapterPatch) (contracts.Adapter, error) {
	return r.t.update(id, func(a *contracts.Adapter) error {
		if p.Name != nil {
			a.Name = *p.Name
		}
		if p.Settings != nil {
			a.Settings = *p.Settings
		}
		if p.BackgroundLog != nil {
			a.BackgroundLog = *p.BackgroundLog
		}
		if p.DeviceID != nil {
			a.DeviceID = *p.DeviceID
		}
		if p.Configured != nil {
			a.Configured = *p.Configured
		}
		return nil
	})
}

// MemDeviceRepo is an in-memory DeviceRepo.
type MemDeviceRepo struct{ t *memTable[contracts.Device] }

// NewMemDeviceRepo returns an empty device repo.
func NewMemDeviceRepo() *MemDeviceRepo {
	return &MemDeviceRepo{t: newMemTable[contracts.Device]("device", 0)}
}

func cloneDevice(d contracts.Device) contracts.Device {
	d.Groups = slices.Clone(d.Groups)
	d.Labels = maps.Clone(d.Labels)
	return d
}

func (r *MemDeviceRepo) ListDevices(_ context.Context, group string, q ListQuery) ([]contracts.Device, error) {
	out := r.t.list(q, func(d contracts.Device) bool { return group == "" || slices.Contains(d.Groups, group) })
	for i := range out {
		out[i] = cloneDevice(out[i])
	}
	return out, nil
}

func (r *MemDeviceRepo) GetDevice(_ context.Context, id string) (contracts.Device, error) {
	d, err := r.t.get(id)
	return cloneDevice(d), err
}

func (r *MemDeviceRepo) CreateDevice(_ context.Context, d contracts.Device) (contracts.Device, error) {
	if d.ID == "" {
		d.ID = NewID()
	}
	d = cloneDevice(d)
	if err := r.t.put(d.ID, d, true); err != nil {
		return contracts.Device{}, err
	}
	return cloneDevice(d), nil
}

func (r *MemDeviceRepo) UpdateDevice(_ context.Context, id string, p DevicePatch) (contracts.Device, error) {
	d, err := r.t.update(id, func(d *contracts.Device) error {
		if err := p.ApplyName(d); err != nil {
			return err
		}
		if p.Groups != nil {
			d.Groups = slices.Clone(*p.Groups)
		}
		if p.Inventory != nil {
			d.Inventory = *p.Inventory
		}
		if p.Labels != nil {
			d.Labels = maps.Clone(*p.Labels)
		}
		return nil
	})
	return cloneDevice(d), err
}

func (r *MemDeviceRepo) DeleteDevice(_ context.Context, id string) error { return r.t.delete(id) }

// MemGroupRepo is an in-memory GroupRepo.
type MemGroupRepo struct {
	t *memTable[contracts.DeviceGroup]
}

// NewMemGroupRepo returns an empty group repo.
func NewMemGroupRepo() *MemGroupRepo {
	return &MemGroupRepo{t: newMemTable[contracts.DeviceGroup]("group", 0)}
}

func (r *MemGroupRepo) ListGroups(_ context.Context, q ListQuery) ([]contracts.DeviceGroup, error) {
	return r.t.list(q, nil), nil
}

func (r *MemGroupRepo) GetGroup(_ context.Context, id string) (contracts.DeviceGroup, error) {
	return r.t.get(id)
}

func (r *MemGroupRepo) CreateGroup(_ context.Context, g contracts.DeviceGroup) (contracts.DeviceGroup, error) {
	if g.ID == "" {
		g.ID = NewID()
	}
	g.Labels = maps.Clone(g.Labels)
	r.t.mu.RLock()
	for _, other := range r.t.m {
		if strings.EqualFold(other.Name, g.Name) {
			r.t.mu.RUnlock()
			return contracts.DeviceGroup{}, &contracts.Error{Code: contracts.ErrConflict, Message: "group name already exists", Details: map[string]any{"name": g.Name}}
		}
	}
	r.t.mu.RUnlock()
	if err := r.t.put(g.ID, g, true); err != nil {
		return contracts.DeviceGroup{}, err
	}
	return g, nil
}

func (r *MemGroupRepo) UpdateGroup(_ context.Context, id string, p GroupPatch) (contracts.DeviceGroup, error) {
	return r.t.update(id, func(g *contracts.DeviceGroup) error {
		if p.Name != nil {
			g.Name = *p.Name
		}
		if p.Description != nil {
			g.Description = *p.Description
		}
		if p.Labels != nil {
			g.Labels = maps.Clone(*p.Labels)
		}
		return nil
	})
}

func (r *MemGroupRepo) DeleteGroup(_ context.Context, id string) error { return r.t.delete(id) }

// MemBookmarkRepo is an in-memory BookmarkRepo.
type MemBookmarkRepo struct{ t *memTable[contracts.Bookmark] }

// NewMemBookmarkRepo returns an empty bookmark repo.
func NewMemBookmarkRepo() *MemBookmarkRepo {
	return &MemBookmarkRepo{t: newMemTable[contracts.Bookmark]("bookmark", 0)}
}

func (r *MemBookmarkRepo) ListBookmarks(_ context.Context, sessionID string, q ListQuery) ([]contracts.Bookmark, error) {
	return r.t.list(q, func(b contracts.Bookmark) bool { return sessionID == "" || b.SessionID == sessionID }), nil
}

func (r *MemBookmarkRepo) PutBookmark(_ context.Context, b contracts.Bookmark) error {
	if b.ID == "" {
		b.ID = NewID()
	}
	return r.t.put(b.ID, b, false)
}

// MemEventRepo is a bounded in-memory ring of events (oldest evicted).
type MemEventRepo struct {
	mu   sync.Mutex
	max  int
	ring []contracts.Event
}

// NewMemEventRepo returns an event ring holding at most max events.
func NewMemEventRepo(max int) *MemEventRepo {
	if max <= 0 {
		max = 1000
	}
	return &MemEventRepo{max: max}
}

func (r *MemEventRepo) AppendEvent(_ context.Context, e contracts.Event) (contracts.Event, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e.ID = NewID() // monotonic, so the ring stays sorted
	if e.TS.IsZero() {
		e.TS = contracts.Now()
	}
	if len(r.ring) >= r.max {
		copy(r.ring, r.ring[1:])
		r.ring = r.ring[:len(r.ring)-1]
	}
	r.ring = append(r.ring, e)
	return e, nil
}

func (r *MemEventRepo) ListEvents(_ context.Context, q EventQuery) ([]contracts.Event, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	limit := q.Limit
	if limit <= 0 {
		limit = len(r.ring)
	}
	var out []contracts.Event
	for _, e := range r.ring {
		if len(out) >= limit {
			break
		}
		if e.ID > q.Since && (q.Category == "" || e.Category == q.Category) {
			out = append(out, e)
		}
	}
	return out, nil
}
