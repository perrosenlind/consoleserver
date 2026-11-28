package wifiap

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Kind is the persist.Spec kind of access points.
const Kind = "wifiap"

// StateNeedsSecret marks a restored persistent AP waiting for its passphrase.
const StateNeedsSecret = "needs_secret"

// SecretSource returns the passphrase of a persistent AP (or service AP) by
// id at restore time. It is optional.
type SecretSource func(id string) (string, error)

// Config configures a Manager. Runner and FS are required.
type Config struct {
	Runner       sys.Runner
	FS           sys.FS
	Mgmt         sys.Management // AP on a management interface requires confirmation
	Clock        sys.Clock
	Store        *persist.Store // optional
	Log          *slog.Logger
	SecretSource SecretSource // optional

	Binary string // default "hostapd"
	RunDir string // default /run/csd/hostapd (must be tmpfs)
	// ProfilesPath stores named AP profiles (see profiles.go); "" disables
	// the profile endpoints.
	ProfilesPath string
	MaxAPs       int // default 2

	MinBackoff, MaxBackoff time.Duration
	MaxRestarts            int // default 10
}

// Status is the runtime view of an AP.
type Status struct {
	Spec Spec `json:"spec"`
	// State is the supervisor state, or "needs_secret".
	State   string          `json:"state"`
	Process *sys.ProcStatus `json:"process,omitempty"`
}

type ap struct {
	spec Spec
	conf string
	sup  *sys.Supervisor // nil while needs_secret
}

func (a *ap) status() Status {
	if a.sup == nil {
		return Status{Spec: a.spec, State: StateNeedsSecret}
	}
	ps := a.sup.Status()
	return Status{Spec: a.spec, State: string(ps.State), Process: &ps}
}

// Manager owns hostapd instances.
type Manager struct {
	cfg    Config
	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	aps      map[string]*ap
	profiles map[string]Spec
}

// New returns a Manager.
func New(cfg Config) *Manager {
	if cfg.Binary == "" {
		cfg.Binary = "hostapd"
	}
	if cfg.RunDir == "" {
		cfg.RunDir = "/run/csd/hostapd"
	}
	if cfg.MaxAPs <= 0 {
		cfg.MaxAPs = 2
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
	m := &Manager{cfg: cfg, ctx: ctx, cancel: cancel, aps: map[string]*ap{}, profiles: map[string]Spec{}}
	m.loadProfiles()
	return m
}

// ConfigPath returns the hostapd config path of id.
func (m *Manager) ConfigPath(id string) string { return path.Join(m.cfg.RunDir, id+".conf") }

func (m *Manager) checkMgmt(s Spec) error {
	if m.cfg.Mgmt != nil && m.cfg.Mgmt.IsManagement(s.Interface) && !s.ConfirmManagement {
		return contracts.Errf(contracts.ErrConflict, fmt.Sprintf("%s is the management interface; starting an AP on it can cut off access (set confirm_management=true to proceed)", s.Interface))
	}
	return nil
}

// Start starts (or replaces) an AP and records its spec (without the
// passphrase) in the store.
func (m *Manager) Start(ctx context.Context, s Spec, passphrase string) (Status, error) {
	st, err := m.StartInternal(ctx, s, passphrase)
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

// StartInternal is Start without the store (used by the service AP).
func (m *Manager) StartInternal(_ context.Context, s Spec, passphrase string) (Status, error) {
	if err := s.Validate(); err != nil {
		return Status{}, err
	}
	if err := ValidatePassphrase(passphrase); err != nil {
		return Status{}, err
	}
	if err := m.checkMgmt(s); err != nil {
		return Status{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.aps[s.ID]; ok {
		m.teardownLocked(old)
		delete(m.aps, s.ID)
	}
	for id, other := range m.aps {
		if other.spec.Interface == s.Interface {
			return Status{}, contracts.Errf(contracts.ErrConflict, fmt.Sprintf("interface %s is already used by AP %s", s.Interface, id))
		}
	}
	if len(m.aps) >= m.cfg.MaxAPs {
		return Status{}, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("too many access points (max %d)", m.cfg.MaxAPs))
	}
	conf := m.ConfigPath(s.ID)
	if err := m.cfg.FS.MkdirAll(m.cfg.RunDir, 0o700); err != nil {
		return Status{}, err
	}
	if err := m.cfg.FS.WriteFile(conf, []byte(Render(s, passphrase)), 0o600); err != nil {
		return Status{}, err
	}
	sup := sys.NewSupervisor(sys.SupervisorConfig{
		Name:        "hostapd/" + s.ID,
		Runner:      m.cfg.Runner,
		Cmd:         func() (sys.Cmd, error) { return sys.Cmd{Name: m.cfg.Binary, Args: []string{conf}}, nil },
		Clock:       m.cfg.Clock,
		Restart:     sys.RestartAlways,
		MinBackoff:  m.cfg.MinBackoff,
		MaxBackoff:  m.cfg.MaxBackoff,
		MaxRestarts: m.cfg.MaxRestarts,
		Log:         m.cfg.Log,
	})
	if err := sup.Start(m.ctx); err != nil {
		_ = wipe(m.cfg.FS, conf)
		return Status{}, contracts.Errf(contracts.ErrUnavailable, "start hostapd: "+err.Error())
	}
	a := &ap{spec: s, conf: conf, sup: sup}
	m.aps[s.ID] = a
	m.cfg.Log.Info("wifi ap started", "id", s.ID, "interface", s.Interface, "ssid", s.SSID, "channel", s.Channel, "security", s.Security)
	return a.status(), nil
}

func (m *Manager) teardownLocked(a *ap) {
	if a.sup != nil {
		a.sup.Stop()
	}
	if err := wipe(m.cfg.FS, a.conf); err != nil {
		m.cfg.Log.Error("wipe hostapd config failed", "id", a.spec.ID, "err", err)
	}
}

// Stop stops an AP, wipes its config and removes it from the store.
func (m *Manager) Stop(_ context.Context, id string) error {
	if err := m.stop(id); err != nil {
		return err
	}
	if m.cfg.Store != nil {
		return m.cfg.Store.Delete(Kind, id)
	}
	return nil
}

// StopInternal is Stop without the store.
func (m *Manager) StopInternal(_ context.Context, id string) error { return m.stop(id) }

func (m *Manager) stop(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.aps[id]
	if !ok {
		return contracts.Errf(contracts.ErrNotFound, "no access point "+id)
	}
	delete(m.aps, id)
	m.teardownLocked(a)
	m.cfg.Log.Info("wifi ap stopped", "id", id)
	return nil
}

// ProvideSecret starts an AP that is waiting in state needs_secret.
func (m *Manager) ProvideSecret(ctx context.Context, id, passphrase string) (Status, error) {
	m.mu.Lock()
	a, ok := m.aps[id]
	m.mu.Unlock()
	if !ok {
		return Status{}, contracts.Errf(contracts.ErrNotFound, "no access point "+id)
	}
	if a.sup != nil {
		return Status{}, contracts.Errf(contracts.ErrConflict, "access point "+id+" is already running")
	}
	m.mu.Lock()
	delete(m.aps, id)
	m.mu.Unlock()
	st, err := m.StartInternal(ctx, a.spec, passphrase)
	if err != nil {
		m.mu.Lock()
		if _, exists := m.aps[id]; !exists {
			m.aps[id] = a
		}
		m.mu.Unlock()
	}
	return st, err
}

// Get returns one AP.
func (m *Manager) Get(id string) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.aps[id]
	if !ok {
		return Status{}, contracts.Errf(contracts.ErrNotFound, "no access point "+id)
	}
	return a.status(), nil
}

// List returns all APs sorted by id.
func (m *Manager) List() []Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Status, 0, len(m.aps))
	for _, a := range m.aps {
		out = append(out, a.status())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Spec.ID < out[j].Spec.ID })
	return out
}

// Close stops every AP and wipes configs (store untouched).
func (m *Manager) Close() {
	m.mu.Lock()
	for id, a := range m.aps {
		m.teardownLocked(a)
		delete(m.aps, id)
	}
	m.mu.Unlock()
	m.cancel()
}

// restore re-creates a persistent AP: with a secret it starts, otherwise
// it is parked in needs_secret.
func (m *Manager) restore(ctx context.Context, s Spec) error {
	if m.cfg.SecretSource != nil {
		if pass, err := m.cfg.SecretSource(s.ID); err == nil && pass != "" {
			_, err := m.StartInternal(ctx, s, pass)
			return err
		} else if err != nil {
			m.cfg.Log.Warn("no secret for persistent access point", "id", s.ID, "err", err)
		}
	}
	if err := s.Validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.aps[s.ID] = &ap{spec: s, conf: m.ConfigPath(s.ID)}
	m.cfg.Log.Warn("persistent access point waiting for passphrase", "id", s.ID)
	return nil
}

// Restorer returns the persist.Restorer for Kind.
func (m *Manager) Restorer() persist.Restorer {
	return persist.RestorerFuncs{
		RestoreFn: func(ctx context.Context, sp persist.Spec) error {
			var s Spec
			if err := json.Unmarshal(sp.Config, &s); err != nil {
				return err
			}
			return m.restore(ctx, s)
		},
		CleanupFn: func(_ context.Context, sp persist.Spec) error {
			if !sys.ValidID(sp.ID) {
				return nil
			}
			return wipe(m.cfg.FS, m.ConfigPath(sp.ID))
		},
	}
}

// wipe overwrites a file with zeros and removes it. With the real OSFS the
// overwrite is done in place (same inode); with other FS implementations
// a zero-filled replacement is written first.
func wipe(fs sys.FS, p string) error {
	fi, err := fs.Stat(p)
	if err != nil {
		if sys.IsNotExist(err) {
			return nil
		}
		return err
	}
	zeros := make([]byte, fi.Size)
	if o, ok := fs.(sys.OSFS); ok {
		full := p
		if o.Root != "" {
			full = filepath.Join(o.Root, p)
		}
		f, err := os.OpenFile(full, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		_, werr := f.Write(zeros)
		serr := f.Sync()
		cerr := f.Close()
		for _, e := range []error{werr, serr, cerr} {
			if e != nil {
				return e
			}
		}
	} else if err := fs.WriteFile(p, zeros, 0o600); err != nil {
		return err
	}
	return fs.Remove(p)
}
