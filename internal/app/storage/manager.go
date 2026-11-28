package storage

import (
	"context"
	"fmt"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Route sends one category to a target sub-directory.
type Route struct {
	Category Category `json:"category"`
	TargetID string   `json:"target_id"`
	Subdir   string   `json:"subdir,omitempty"` // relative; default = category name
}

func (r Route) dir() string {
	if r.Subdir == "" {
		return string(r.Category)
	}
	return r.Subdir
}

// Validate checks the route in isolation.
func (r Route) Validate() error {
	if !r.Category.Valid() {
		return invalid("unknown category " + string(r.Category))
	}
	if r.TargetID == "" {
		return invalid("route target_id is required")
	}
	if r.Subdir != "" {
		c := path.Clean(r.Subdir)
		if path.IsAbs(r.Subdir) || c != r.Subdir || c == "." || c == ".." || strings.HasPrefix(c, "../") {
			return invalid("route subdir must be a clean relative path inside the target")
		}
	}
	return nil
}

// HealthStatus is a target health level.
type HealthStatus string

const (
	HealthOK       HealthStatus = "ok"
	HealthDegraded HealthStatus = "degraded"
	HealthFailing  HealthStatus = "failing"
)

// TargetHealth is the result of a health check of one target.
type TargetHealth struct {
	TargetID    string       `json:"target_id"`
	Kind        Kind         `json:"kind"`
	MountPoint  string       `json:"mount_point"`
	Mounted     bool         `json:"mounted"`
	Usage       Usage        `json:"usage"`
	UsedPercent float64      `json:"used_percent"`
	Status      HealthStatus `json:"status"`
	Message     string       `json:"message,omitempty"`
	CheckedAt   time.Time    `json:"checked_at"`
}

// Config configures a Manager.
type Config struct {
	Targets  []Target
	Routes   []Route
	Policies []Policy // missing categories use DefaultPolicies
	// Health thresholds in percent used (defaults 85 and 95).
	DegradedPercent float64
	FailingPercent  float64
	Mounter         Mounter // required when any target NeedsMount
	FS              FS      // default OSFS
	Events          EventSink
	Clock           func() time.Time
	InUse           func(path string) bool
	// Persist, if set, saves targets/routes/policies after REST changes
	// (CreateTarget, UpdateTarget, DeleteTarget, SetRoutes, UpdatePolicies).
	Persist Persister
	// Authz, if set, authorizes every REST handler (nil allows).
	Authz authz.Authorizer
}

// Manager owns targets, routes, policies, health and retention runs.
type Manager struct {
	mu       sync.RWMutex
	targets  map[string]Target
	order    []string
	routes   map[Category]Route
	policies map[Category]Policy
	degraded float64
	failing  float64
	mounter  Mounter
	fs       FS
	events   EventSink
	clock    func() time.Time
	inUse    func(string) bool
	persist  Persister
	authz    authz.Authorizer

	cfgMu      sync.Mutex // serializes configuration changes (validate, persist, commit)
	runMu      sync.Mutex // one retention run at a time
	healthMu   sync.Mutex
	lastHealth map[string]string // target id -> status|cause
}

// NewManager validates cfg and returns a Manager.
func NewManager(cfg Config) (*Manager, error) {
	m := &Manager{
		targets:    map[string]Target{},
		routes:     map[Category]Route{},
		policies:   DefaultPolicies(),
		degraded:   cfg.DegradedPercent,
		failing:    cfg.FailingPercent,
		mounter:    cfg.Mounter,
		fs:         cfg.FS,
		events:     cfg.Events,
		clock:      cfg.Clock,
		inUse:      cfg.InUse,
		persist:    cfg.Persist,
		authz:      cfg.Authz,
		lastHealth: map[string]string{},
	}
	if m.degraded == 0 {
		m.degraded = 85
	}
	if m.failing == 0 {
		m.failing = 95
	}
	if m.degraded <= 0 || m.failing > 100 || m.degraded >= m.failing {
		return nil, invalid("health thresholds must satisfy 0 < degraded < failing <= 100")
	}
	if m.fs == nil {
		m.fs = OSFS{}
	}
	if m.clock == nil {
		m.clock = contracts.Now
	}
	mounts := map[string]string{}
	for _, t := range cfg.Targets {
		if err := t.Validate(); err != nil {
			return nil, err
		}
		if _, dup := m.targets[t.ID]; dup {
			return nil, invalid("duplicate target id " + t.ID)
		}
		if other, dup := mounts[t.MountPoint]; dup {
			return nil, invalid("targets " + other + " and " + t.ID + " share a mount point")
		}
		if t.NeedsMount() && m.mounter == nil {
			return nil, invalid("target " + t.ID + " needs a Mounter")
		}
		mounts[t.MountPoint] = t.ID
		m.targets[t.ID] = t
		m.order = append(m.order, t.ID)
	}
	for _, r := range cfg.Routes {
		if err := r.Validate(); err != nil {
			return nil, err
		}
		if _, ok := m.targets[r.TargetID]; !ok {
			return nil, invalid("route " + string(r.Category) + " references unknown target " + r.TargetID)
		}
		if _, dup := m.routes[r.Category]; dup {
			return nil, invalid("duplicate route for category " + string(r.Category))
		}
		m.routes[r.Category] = r
	}
	if err := m.SetPolicies(cfg.Policies); err != nil {
		return nil, err
	}
	return m, nil
}

// Targets returns the configured targets in configuration order.
func (m *Manager) Targets() []Target {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Target, 0, len(m.order))
	for _, id := range m.order {
		out = append(out, m.targets[id])
	}
	return out
}

// Routes returns the routes in category order.
func (m *Manager) Routes() []Route {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Route
	for _, c := range Categories() {
		if r, ok := m.routes[c]; ok {
			out = append(out, r)
		}
	}
	return out
}

// Resolve returns the directory where data of category c is stored.
func (m *Manager) Resolve(c Category) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !c.Valid() {
		return "", invalid("unknown category " + string(c))
	}
	r, ok := m.routes[c]
	if !ok {
		return "", contracts.Errf(contracts.ErrNotFound, "no storage route for category "+string(c))
	}
	return path.Join(m.targets[r.TargetID].MountPoint, r.dir()), nil
}

// Policies returns the effective policies (forced protection applied) in category order.
func (m *Manager) Policies() []Policy {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]Policy, 0, len(m.policies))
	for _, c := range Categories() {
		if p, ok := m.policies[c]; ok {
			out = append(out, p)
		}
	}
	return out
}

// Policy returns the effective policy of c.
func (m *Manager) Policy(c Category) (Policy, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.policies[c]
	return p, ok
}

// SetPolicies replaces the given categories' policies (others keep their
// current value). Forced-protected categories stay protected.
func (m *Manager) SetPolicies(ps []Policy) error {
	if err := validatePolicies(ps); err != nil {
		return err
	}
	m.cfgMu.Lock()
	defer m.cfgMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range ps {
		m.policies[p.Category] = p.Normalize()
	}
	for c, p := range m.policies {
		m.policies[c] = p.Normalize()
	}
	return nil
}

// MountAll mounts every target that needs it and is not yet mounted. It
// returns the first error after trying all targets.
func (m *Manager) MountAll(ctx context.Context) error {
	var first error
	for _, t := range m.Targets() {
		if !t.NeedsMount() {
			continue
		}
		ok, err := m.mounter.IsMounted(ctx, t.MountPoint)
		if err == nil && !ok {
			err = m.mounter.Mount(ctx, t)
		}
		if err != nil && first == nil {
			first = fmt.Errorf("mount %s: %w", t.ID, err)
		}
	}
	return first
}

// Health checks all targets (read-only: mount state and statfs) and emits
// events on transitions into degraded/failing and back to ok.
func (m *Manager) Health(ctx context.Context) []TargetHealth {
	out := make([]TargetHealth, 0)
	for _, t := range m.Targets() {
		out = append(out, m.checkTarget(ctx, t))
	}
	m.healthMu.Lock()
	defer m.healthMu.Unlock()
	for _, h := range out {
		unhealthy := !h.Mounted || h.Usage.Total == 0
		key := string(h.Status)
		if h.Status != HealthOK && unhealthy {
			key += "|unhealthy"
		}
		prev, seen := m.lastHealth[h.TargetID]
		m.lastHealth[h.TargetID] = key
		if seen && prev == key || !seen && h.Status == HealthOK {
			continue
		}
		data := map[string]any{"target_id": h.TargetID, "status": string(h.Status), "used_percent": h.UsedPercent, "mounted": h.Mounted}
		switch {
		case h.Status == HealthOK:
			m.emit(newEvent(h.CheckedAt, "notice", EvStorageRecovered, "storage target "+h.TargetID+" is healthy again", data))
		case unhealthy:
			m.emit(newEvent(h.CheckedAt, "error", EvStorageUnhealthy, "storage target "+h.TargetID+": "+h.Message, data))
		case h.Status == HealthFailing:
			m.emit(newEvent(h.CheckedAt, "critical", EvStorageLowSpace, "storage target "+h.TargetID+": "+h.Message, data))
		default:
			m.emit(newEvent(h.CheckedAt, "warning", EvStorageLowSpace, "storage target "+h.TargetID+": "+h.Message, data))
		}
	}
	return out
}

func (m *Manager) checkTarget(ctx context.Context, t Target) TargetHealth {
	h := TargetHealth{TargetID: t.ID, Kind: t.Kind, MountPoint: t.MountPoint, CheckedAt: m.clock().UTC(), Mounted: true}
	if t.NeedsMount() {
		ok, err := m.mounter.IsMounted(ctx, t.MountPoint)
		if err != nil {
			h.Mounted, h.Status, h.Message = false, HealthFailing, "mount check failed: "+err.Error()
			return h
		}
		if !ok {
			h.Mounted, h.Status, h.Message = false, HealthFailing, "not mounted"
			return h
		}
	}
	u, err := m.fs.Usage(t.MountPoint)
	if err != nil {
		h.Status, h.Message = HealthFailing, "statfs failed: "+err.Error()
		return h
	}
	h.Usage, h.UsedPercent = u, u.UsedPercent()
	switch {
	case u.Total == 0:
		h.Status, h.Message = HealthFailing, "filesystem reports zero capacity"
	case h.UsedPercent >= m.failing:
		h.Status, h.Message = HealthFailing, fmt.Sprintf("disk %.1f%% used (failing threshold %.0f%%)", h.UsedPercent, m.failing)
	case h.UsedPercent >= m.degraded:
		h.Status, h.Message = HealthDegraded, fmt.Sprintf("disk %.1f%% used (degraded threshold %.0f%%)", h.UsedPercent, m.degraded)
	default:
		h.Status = HealthOK
	}
	return h
}

func (m *Manager) emit(ev contracts.Event) {
	if m.events != nil {
		m.events.Emit(ev)
	}
}

// Scopes returns the retention scopes for all routed categories that have a policy.
func (m *Manager) Scopes() []Scope {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []Scope
	for _, c := range Categories() {
		r, ok := m.routes[c]
		if !ok {
			continue
		}
		p, ok := m.policies[c]
		if !ok {
			continue
		}
		out = append(out, Scope{Category: c, TargetID: r.TargetID, Dir: path.Join(m.targets[r.TargetID].MountPoint, r.dir()), Policy: p})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TargetID < out[j].TargetID })
	return out
}

// RunRetention plans retention over all scopes and, unless dryRun, applies
// it. Only one run executes at a time; a concurrent call gets ErrConflict.
func (m *Manager) RunRetention(ctx context.Context, dryRun bool) (Report, error) {
	if !m.runMu.TryLock() {
		return Report{}, contracts.Errf(contracts.ErrConflict, "a retention run is already in progress")
	}
	defer m.runMu.Unlock()
	e := &Engine{FS: m.fs, Clock: m.clock, InUse: m.inUse, Events: m.events}
	plan, err := e.Plan(ctx, m.Scopes())
	if err != nil || dryRun {
		return plan, err
	}
	return e.Apply(ctx, plan)
}
