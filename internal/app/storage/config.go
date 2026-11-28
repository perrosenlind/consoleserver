package storage

import (
	"context"
	"log/slog"
	"slices"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Persister saves the storage configuration after a successful change.
// *dbstore.StorageStore implements it. Each call receives the complete,
// new list (targets in configuration order, routes and effective policies
// in category order).
type Persister interface {
	SaveTargets(ctx context.Context, ts []Target) error
	SaveRoutes(ctx context.Context, rs []Route) error
	SavePolicies(ctx context.Context, ps []Policy) error
}

// MaxTargets bounds the number of configured targets.
const MaxTargets = 64

// localOnlyKinds lists, per category, the only target kinds it may be
// routed to (docs/12-storage.md §1.1: pcap rings never go to SMB/NFS).
var localOnlyKinds = map[Category][]Kind{
	CatPCAP: {KindLocal, KindUSB, KindSSD},
}

// RouteAllowed reports whether category c may be routed to a target of kind k.
func RouteAllowed(c Category, k Kind) error {
	if allowed, ok := localOnlyKinds[c]; ok && !slices.Contains(allowed, k) {
		return invalid("category " + string(c) + " must not be routed to " + string(k) + " storage")
	}
	return nil
}

func errPersist(err error) error {
	slog.Error("storage: saving configuration failed", "err", err)
	return contracts.Errf(contracts.ErrInternal, "saving the storage configuration failed")
}

// snapshot returns copies of targets (in order) and routes (category order).
// Caller holds m.mu (read).
func (m *Manager) snapshotLocked() ([]Target, map[Category]Route) {
	ts := make([]Target, 0, len(m.order))
	for _, id := range m.order {
		ts = append(ts, m.targets[id])
	}
	rs := make(map[Category]Route, len(m.routes))
	for c, r := range m.routes {
		rs[c] = r
	}
	return ts, rs
}

func routeList(rs map[Category]Route) []Route {
	out := make([]Route, 0, len(rs))
	for _, c := range Categories() {
		if r, ok := rs[c]; ok {
			out = append(out, r)
		}
	}
	return out
}

// commit replaces targets and routes. Caller holds m.cfgMu, not m.mu.
func (m *Manager) commit(ts []Target, rs map[Category]Route) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.targets = make(map[string]Target, len(ts))
	m.order = m.order[:0]
	for _, t := range ts {
		m.targets[t.ID] = t
		m.order = append(m.order, t.ID)
	}
	m.routes = rs
}

func (m *Manager) validateTarget(t Target, others []Target) error {
	if err := t.Validate(); err != nil {
		return err
	}
	if t.NeedsMount() && m.mounter == nil {
		return invalid("target " + t.ID + " needs a Mounter")
	}
	for _, o := range others {
		if o.ID != t.ID && o.MountPoint == t.MountPoint {
			return contracts.Errf(contracts.ErrConflict, "mount point "+t.MountPoint+" is used by target "+o.ID)
		}
	}
	return nil
}

// CreateTarget adds a target. It fails with conflict if the id or mount
// point is taken and resource_limit beyond MaxTargets.
func (m *Manager) CreateTarget(ctx context.Context, t Target) (Target, error) {
	m.cfgMu.Lock()
	defer m.cfgMu.Unlock()
	m.mu.RLock()
	ts, rs := m.snapshotLocked()
	_, exists := m.targets[t.ID]
	m.mu.RUnlock()
	if err := m.validateTarget(t, ts); err != nil {
		return Target{}, err
	}
	if exists {
		return Target{}, contracts.Errf(contracts.ErrConflict, "target "+t.ID+" already exists")
	}
	if len(ts) >= MaxTargets {
		return Target{}, contracts.Errf(contracts.ErrResourceLimit, "too many storage targets")
	}
	ts = append(ts, t)
	if m.persist != nil {
		if err := m.persist.SaveTargets(ctx, ts); err != nil {
			return Target{}, errPersist(err)
		}
	}
	m.commit(ts, rs)
	return t, nil
}

// UpdateTarget replaces an existing target (same id). Routed categories
// must still be allowed on the new kind.
func (m *Manager) UpdateTarget(ctx context.Context, t Target) (Target, error) {
	m.cfgMu.Lock()
	defer m.cfgMu.Unlock()
	m.mu.RLock()
	ts, rs := m.snapshotLocked()
	_, exists := m.targets[t.ID]
	m.mu.RUnlock()
	if !exists {
		return Target{}, contracts.Errf(contracts.ErrNotFound, "storage target "+t.ID+" not found")
	}
	if err := m.validateTarget(t, ts); err != nil {
		return Target{}, err
	}
	for _, r := range rs {
		if r.TargetID == t.ID {
			if err := RouteAllowed(r.Category, t.Kind); err != nil {
				return Target{}, err
			}
		}
	}
	for i := range ts {
		if ts[i].ID == t.ID {
			ts[i] = t
		}
	}
	if m.persist != nil {
		if err := m.persist.SaveTargets(ctx, ts); err != nil {
			return Target{}, errPersist(err)
		}
	}
	m.commit(ts, rs)
	return t, nil
}

// DeleteOptions says what happens to categories routed to (and data on) a
// removed target.
type DeleteOptions struct {
	// MigrateTo re-routes the target's categories to this target. Data
	// already on the removed medium is not copied by csd-app.
	MigrateTo string
	// Orphan leaves the data on the medium; its categories fall back to the
	// first remaining local target (or become unrouted if there is none).
	Orphan bool
}

// DeleteTarget removes a target. A target that is routed or still holds
// data needs opts.MigrateTo or opts.Orphan (409 conflict otherwise). The
// last local target cannot be removed. A mounted network/removable target
// is unmounted afterwards (best effort).
func (m *Manager) DeleteTarget(ctx context.Context, id string, opts DeleteOptions) error {
	if opts.MigrateTo != "" && opts.Orphan {
		return invalid("migrate_to and orphan are mutually exclusive")
	}
	m.cfgMu.Lock()
	defer m.cfgMu.Unlock()
	m.mu.RLock()
	ts, rs := m.snapshotLocked()
	t, exists := m.targets[id]
	m.mu.RUnlock()
	if !exists {
		return contracts.Errf(contracts.ErrNotFound, "storage target "+id+" not found")
	}
	var fallback *Target
	for i := range ts {
		if ts[i].ID != id && ts[i].Kind == KindLocal && fallback == nil {
			fallback = &ts[i]
		}
	}
	if t.Kind == KindLocal && fallback == nil {
		return contracts.Errf(contracts.ErrConflict, "the last local storage target cannot be removed")
	}
	var routed []string
	for _, c := range Categories() {
		if r, ok := rs[c]; ok && r.TargetID == id {
			routed = append(routed, string(c))
		}
	}
	hasData := false
	if files, _, err := m.fs.List(ctx, t.MountPoint, 1); err == nil && len(files) > 0 {
		hasData = true
	}
	if opts.MigrateTo == "" && !opts.Orphan && (len(routed) > 0 || hasData) {
		return &contracts.Error{Code: contracts.ErrConflict, Message: "target " + id + " is in use; choose migrate_to or orphan",
			Details: map[string]any{"reason": "target_in_use", "routes": routed, "has_data": hasData}}
	}
	var dst *Target
	switch {
	case opts.MigrateTo != "":
		if opts.MigrateTo == id {
			return invalid("migrate_to must name another target")
		}
		for i := range ts {
			if ts[i].ID == opts.MigrateTo {
				dst = &ts[i]
			}
		}
		if dst == nil {
			return contracts.Errf(contracts.ErrNotFound, "storage target "+opts.MigrateTo+" not found")
		}
	case opts.Orphan:
		dst = fallback
	}
	for c, r := range rs {
		if r.TargetID != id {
			continue
		}
		if dst == nil {
			delete(rs, c)
			continue
		}
		if err := RouteAllowed(c, dst.Kind); err != nil {
			return err
		}
		r.TargetID = dst.ID
		rs[c] = r
	}
	ts = slices.DeleteFunc(ts, func(x Target) bool { return x.ID == id })
	if m.persist != nil {
		if len(routed) > 0 {
			if err := m.persist.SaveRoutes(ctx, routeList(rs)); err != nil {
				return errPersist(err)
			}
		}
		if err := m.persist.SaveTargets(ctx, ts); err != nil {
			return errPersist(err)
		}
	}
	m.commit(ts, rs)
	m.healthMu.Lock()
	delete(m.lastHealth, id)
	m.healthMu.Unlock()
	if t.NeedsMount() && m.mounter != nil {
		if ok, err := m.mounter.IsMounted(ctx, t.MountPoint); err == nil && ok {
			if err := m.mounter.Unmount(ctx, t.MountPoint); err != nil {
				slog.Warn("storage: unmount of removed target failed", "target", id, "err", err)
			}
		}
	}
	return nil
}

// SetRoutes replaces all routes. Every route must be valid, reference an
// existing target allowed for its category, and categories must be unique.
func (m *Manager) SetRoutes(ctx context.Context, routes []Route) ([]Route, error) {
	if len(routes) > len(Categories()) {
		return nil, invalid("too many routes")
	}
	m.cfgMu.Lock()
	defer m.cfgMu.Unlock()
	m.mu.RLock()
	ts, _ := m.snapshotLocked()
	byID := make(map[string]Target, len(ts))
	for _, t := range ts {
		byID[t.ID] = t
	}
	m.mu.RUnlock()
	rs := make(map[Category]Route, len(routes))
	for _, r := range routes {
		if err := r.Validate(); err != nil {
			return nil, err
		}
		t, ok := byID[r.TargetID]
		if !ok {
			return nil, invalid("route " + string(r.Category) + " references unknown target " + r.TargetID)
		}
		if err := RouteAllowed(r.Category, t.Kind); err != nil {
			return nil, err
		}
		if _, dup := rs[r.Category]; dup {
			return nil, invalid("duplicate route for category " + string(r.Category))
		}
		rs[r.Category] = r
	}
	out := routeList(rs)
	if m.persist != nil {
		if err := m.persist.SaveRoutes(ctx, out); err != nil {
			return nil, errPersist(err)
		}
	}
	m.commit(ts, rs)
	return out, nil
}

func validatePolicies(ps []Policy) error {
	seen := map[Category]bool{}
	for _, p := range ps {
		if err := p.Validate(); err != nil {
			return err
		}
		if seen[p.Category] {
			return invalid("duplicate policy for category " + string(p.Category))
		}
		seen[p.Category] = true
	}
	return nil
}

// UpdatePolicies is SetPolicies followed by persisting the effective
// policies; on a persistence failure nothing changes.
func (m *Manager) UpdatePolicies(ctx context.Context, ps []Policy) ([]Policy, error) {
	if err := validatePolicies(ps); err != nil {
		return nil, err
	}
	m.cfgMu.Lock()
	defer m.cfgMu.Unlock()
	m.mu.RLock()
	next := make(map[Category]Policy, len(m.policies))
	for c, p := range m.policies {
		next[c] = p
	}
	m.mu.RUnlock()
	for _, p := range ps {
		next[p.Category] = p.Normalize()
	}
	out := make([]Policy, 0, len(next))
	for _, c := range Categories() {
		if p, ok := next[c]; ok {
			out = append(out, p)
		}
	}
	if m.persist != nil {
		if err := m.persist.SavePolicies(ctx, out); err != nil {
			return nil, errPersist(err)
		}
	}
	m.mu.Lock()
	m.policies = next
	m.mu.Unlock()
	return out, nil
}
