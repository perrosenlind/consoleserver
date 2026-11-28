package dnsmasq

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"path"
	"sort"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Kind is the persist.Spec kind of dnsmasq instances.
const Kind = "dnsmasq"

// Config configures a Manager. Runner and FS are required.
type Config struct {
	Runner  sys.Runner
	FS      sys.FS
	Netlink sys.Netlink    // optional: verifies the interface holds an address in dhcp.subnet
	Mgmt    sys.Management // optional: DHCP on a management interface is refused
	Clock   sys.Clock
	Store   *persist.Store // optional
	Log     *slog.Logger

	Binary       string // default "dnsmasq"
	RunDir       string // default /run/csd/dnsmasq
	LeaseDir     string // default /var/lib/csd/dnsmasq
	MaxInstances int    // default 8

	// Supervisor tuning (defaults from sys.Supervisor).
	MinBackoff, MaxBackoff time.Duration
	MaxRestarts            int // default 10 consecutive failures
}

// Status is the runtime view of one instance.
type Status struct {
	Spec    Spec           `json:"spec"`
	Paths   Paths          `json:"paths"`
	Process sys.ProcStatus `json:"process"`
}

type instance struct {
	spec  Spec
	paths Paths
	sup   *sys.Supervisor
}

// Manager owns all dnsmasq instances.
type Manager struct {
	cfg    Config
	ctx    context.Context
	cancel context.CancelFunc

	mu    sync.Mutex
	insts map[string]*instance
}

// New returns a Manager. Close stops every instance.
func New(cfg Config) *Manager {
	if cfg.Binary == "" {
		cfg.Binary = "dnsmasq"
	}
	if cfg.RunDir == "" {
		cfg.RunDir = "/run/csd/dnsmasq"
	}
	if cfg.LeaseDir == "" {
		cfg.LeaseDir = "/var/lib/csd/dnsmasq"
	}
	if cfg.MaxInstances <= 0 {
		cfg.MaxInstances = 8
	}
	if cfg.MaxRestarts == 0 {
		cfg.MaxRestarts = 10
	}
	if cfg.Clock == nil {
		cfg.Clock = sys.RealClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{cfg: cfg, ctx: ctx, cancel: cancel, insts: map[string]*instance{}}
}

// PathsFor returns the file locations of instance id.
func (m *Manager) PathsFor(id string) Paths {
	return Paths{
		Config: path.Join(m.cfg.RunDir, id+".conf"),
		PID:    path.Join(m.cfg.RunDir, id+".pid"),
		Leases: path.Join(m.cfg.LeaseDir, id+".leases"),
	}
}

// check validates host state: management refusal and interface address.
func (m *Manager) check(s Spec) error {
	if s.DHCP.Enabled && m.cfg.Mgmt != nil && m.cfg.Mgmt.IsManagement(s.Interface) {
		return contracts.Errf(contracts.ErrConflict, fmt.Sprintf("refusing to run a DHCP server on management interface %s", s.Interface))
	}
	if m.cfg.Netlink == nil {
		return nil
	}
	l, err := m.cfg.Netlink.LinkByName(s.Interface)
	if err != nil {
		return contracts.Errf(contracts.ErrNotFound, fmt.Sprintf("interface %s: %v", s.Interface, err))
	}
	if s.DHCP.Enabled {
		for _, a := range l.Addrs {
			if a.Addr().Is4() && s.DHCP.Subnet.Contains(a.Addr()) {
				if a.Addr().Compare(s.DHCP.RangeStart) >= 0 && a.Addr().Compare(s.DHCP.RangeEnd) <= 0 {
					return invalid("interface address %s is inside the DHCP pool", a.Addr())
				}
				return nil
			}
		}
		return invalid("interface %s has no IPv4 address in %s; assign one first", s.Interface, s.DHCP.Subnet)
	}
	return nil
}

// Start creates (or replaces) instance spec.ID and records it in the store.
func (m *Manager) Start(ctx context.Context, s Spec) (Status, error) {
	st, err := m.StartInternal(ctx, s)
	if err != nil {
		return st, err
	}
	if m.cfg.Store != nil {
		if err := m.cfg.Store.Put(Kind, st.Spec.ID, st.Spec.Persistent, st.Spec); err != nil {
			_ = m.stop(st.Spec.ID)
			return Status{}, err
		}
	}
	return st, nil
}

// StartInternal is Start without recording the spec in the store. Composite
// services (the Wi-Fi service AP) use it and persist themselves.
func (m *Manager) StartInternal(_ context.Context, s Spec) (Status, error) {
	if err := s.Normalize(); err != nil {
		return Status{}, err
	}
	if err := m.check(s); err != nil {
		return Status{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.insts[s.ID]; ok {
		if old.spec.Interface != s.Interface {
			if err := m.ifaceFreeLocked(s.Interface, s.ID); err != nil {
				return Status{}, err
			}
		}
		old.sup.Stop()
		delete(m.insts, s.ID)
	} else {
		if err := m.ifaceFreeLocked(s.Interface, s.ID); err != nil {
			return Status{}, err
		}
		if len(m.insts) >= m.cfg.MaxInstances {
			return Status{}, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("too many dnsmasq instances (max %d)", m.cfg.MaxInstances))
		}
	}
	p := m.PathsFor(s.ID)
	if err := m.cfg.FS.MkdirAll(m.cfg.RunDir, 0o755); err != nil {
		return Status{}, err
	}
	if err := m.cfg.FS.MkdirAll(m.cfg.LeaseDir, 0o755); err != nil {
		return Status{}, err
	}
	if err := m.cfg.FS.WriteFile(p.Config, []byte(Render(s, p)), 0o644); err != nil {
		return Status{}, err
	}
	sup := sys.NewSupervisor(sys.SupervisorConfig{
		Name:   "dnsmasq/" + s.ID,
		Runner: m.cfg.Runner,
		Cmd: func() (sys.Cmd, error) {
			return sys.Cmd{Name: m.cfg.Binary, Args: []string{"--conf-file=" + p.Config, "--keep-in-foreground"}}, nil
		},
		Clock:       m.cfg.Clock,
		Restart:     sys.RestartAlways,
		MinBackoff:  m.cfg.MinBackoff,
		MaxBackoff:  m.cfg.MaxBackoff,
		MaxRestarts: m.cfg.MaxRestarts,
		Log:         m.cfg.Log,
	})
	if err := sup.Start(m.ctx); err != nil {
		_ = m.cfg.FS.Remove(p.Config)
		return Status{}, contracts.Errf(contracts.ErrUnavailable, "start dnsmasq: "+err.Error())
	}
	inst := &instance{spec: s, paths: p, sup: sup}
	m.insts[s.ID] = inst
	m.cfg.Log.Info("dnsmasq instance started", "id", s.ID, "interface", s.Interface, "dhcp", s.DHCP.Enabled, "dns", s.DNS.Enabled)
	return inst.status(), nil
}

func (m *Manager) ifaceFreeLocked(iface, id string) error {
	for oid, in := range m.insts {
		if oid != id && in.spec.Interface == iface {
			return contracts.Errf(contracts.ErrConflict, fmt.Sprintf("interface %s is already served by dnsmasq instance %s", iface, oid))
		}
	}
	return nil
}

func (in *instance) status() Status {
	return Status{Spec: in.spec, Paths: in.paths, Process: in.sup.Status()}
}

// Stop stops instance id and removes it from the store.
func (m *Manager) Stop(_ context.Context, id string) error {
	if err := m.stop(id); err != nil {
		return err
	}
	if m.cfg.Store != nil {
		return m.cfg.Store.Delete(Kind, id)
	}
	return nil
}

// StopInternal stops an instance without touching the store.
func (m *Manager) StopInternal(_ context.Context, id string) error { return m.stop(id) }

func (m *Manager) stop(id string) error {
	m.mu.Lock()
	in, ok := m.insts[id]
	delete(m.insts, id)
	m.mu.Unlock()
	if !ok {
		return contracts.Errf(contracts.ErrNotFound, "no dnsmasq instance "+id)
	}
	in.sup.Stop()
	_ = m.cfg.FS.Remove(in.paths.Config)
	_ = m.cfg.FS.Remove(in.paths.PID)
	m.cfg.Log.Info("dnsmasq instance stopped", "id", id)
	return nil
}

// Get returns one instance.
func (m *Manager) Get(id string) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	in, ok := m.insts[id]
	if !ok {
		return Status{}, contracts.Errf(contracts.ErrNotFound, "no dnsmasq instance "+id)
	}
	return in.status(), nil
}

// List returns all instances sorted by id.
func (m *Manager) List() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.insts))
	for _, in := range m.insts {
		out = append(out, in.status())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Spec.ID < out[j].Spec.ID })
	return out
}

// Leases returns the current leases of instance id.
func (m *Manager) Leases(id string) ([]Lease, error) {
	m.mu.Lock()
	in, ok := m.insts[id]
	m.mu.Unlock()
	if !ok {
		return nil, contracts.Errf(contracts.ErrNotFound, "no dnsmasq instance "+id)
	}
	if !in.spec.DHCP.Enabled {
		return []Lease{}, nil
	}
	b, err := m.cfg.FS.ReadFile(in.paths.Leases)
	if err != nil {
		if sys.IsNotExist(err) {
			return []Lease{}, nil
		}
		return nil, err
	}
	l := ParseLeases(b)
	if l == nil {
		l = []Lease{}
	}
	return l, nil
}

// Close stops every instance without touching the store (agent shutdown).
func (m *Manager) Close() {
	m.mu.Lock()
	ids := make([]string, 0, len(m.insts))
	for id := range m.insts {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		_ = m.stop(id)
	}
	m.cancel()
}

// Restorer returns the persist.Restorer for Kind.
func (m *Manager) Restorer() persist.Restorer {
	return persist.RestorerFuncs{
		RestoreFn: func(ctx context.Context, sp persist.Spec) error {
			var s Spec
			if err := json.Unmarshal(sp.Config, &s); err != nil {
				return err
			}
			_, err := m.StartInternal(ctx, s)
			return err
		},
		CleanupFn: func(_ context.Context, sp persist.Spec) error {
			if !sys.ValidID(sp.ID) {
				return nil
			}
			p := m.PathsFor(sp.ID)
			_ = m.cfg.FS.Remove(p.Config)
			_ = m.cfg.FS.Remove(p.PID)
			return nil
		},
	}
}
