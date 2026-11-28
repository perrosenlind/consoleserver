// Package wificlient manages the console server's own Wi-Fi client
// ("station") profiles through NetworkManager, so that several known
// networks can be saved and the device roams to whichever one is in range
// (§46, §47, §88). It also implements the optional offline fallback: when no
// known network connects, a configured service AP is started on the radio.
//
// Backend: nmcli through sys.Runner (`env LC_ALL=C.UTF-8 LANGUAGE=C nmcli -t -e yes ...`),
// no D-Bus dependency.
//
// Ownership: csd-managed profiles are NM keyfiles authored by csd at
// /etc/NetworkManager/system-connections/csd-<uuid>.nmconnection (0600) and
// loaded with `nmcli connection load`; their UUIDs are recorded in
// <state>/netsvc/wificlient.json. Every other NM connection (for example the
// netplan-generated `netplan-wlan0-<ssid>`) is listed read-only and only
// changed by the explicit adopt action.
//
// Secrets: passphrases are accepted per call, written only into the 0600
// keyfile, never put in argv and never returned (`has_passphrase`).
//
// Safety: an operation that can disconnect the management interface runs
// as a transaction with automatic revert (default 90 s) and persisted
// pending state, like iface.ManagementGuard.
package wificlient

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Defaults.
const (
	DefaultKeyfileDir  = "/etc/NetworkManager/system-connections"
	DefaultRevertAfter = 90 * time.Second
	MinRevertAfter     = 10 * time.Second
	MaxRevertAfter     = 10 * time.Minute
	DefaultMaxProfiles = 64
	MaxBulk            = 32
	// Priority ladder used by Order: first = priorityTop, then -priorityStep.
	priorityTop  = 700
	priorityStep = 10
	// csdIDPrefix is prepended to connection.id of csd profiles.
	csdIDPrefix = "csd-"
)

// APInfo reports AP use of radios (implemented over wifiap in netsvc).
type APInfo interface {
	// RadioAP returns the id of the AP running on iface, or "".
	RadioAP(iface string) string
}

// Config configures a Manager. Runner and FS are required.
type Config struct {
	Runner sys.Runner
	FS     sys.FS
	Clock  sys.Clock
	Mgmt   sys.Management
	Log    *slog.Logger
	// StateDir holds wificlient.json and the pending transaction file
	// (default /var/lib/csd/netsvc).
	StateDir   string
	KeyfileDir string // default DefaultKeyfileDir
	// IfacePending returns the id of a pending iface transaction ("" none);
	// only one management transaction may be pending at a time.
	IfacePending func() string
	APs          APInfo   // optional
	Fallback     Fallback // optional (offline fallback AP)
	// SecretSource optionally resolves the fallback AP passphrase by AP
	// profile id (e.g. from the app's vault).
	SecretSource func(id string) (string, error)
	// RefreshManagement recomputes the management set (netsvc); it is
	// called around fallback AP start/stop because a disconnected radio
	// normally drops out of the set, which lets dnsmasq serve DHCP on it.
	RefreshManagement func()
	MaxProfiles       int
}

// Manager owns csd Wi-Fi client profiles.
type Manager struct {
	cfg Config
	nm  nm
	log *slog.Logger

	mu      sync.Mutex
	st      stateFile
	tx      *pendingTx
	txTimer sys.Timer
	last    *Transaction

	roam roamRuntime
}

// stateFile is persisted at <state>/wificlient.json (0600).
type stateFile struct {
	Managed []string      `json:"managed"`
	Roaming RoamingConfig `json:"roaming"`
	// Unmanaged lists devices csd switched to `managed no` (fallback AP);
	// they are handed back to NM at start and close.
	Unmanaged []string `json:"unmanaged_devices,omitempty"`
	// Virtual lists AP interfaces csd created (concurrent AP+STA radios).
	Virtual []string `json:"virtual_ap_interfaces,omitempty"`
}

// New returns a Manager. It does not run any command; call Start.
func New(cfg Config) *Manager {
	if cfg.Clock == nil {
		cfg.Clock = sys.RealClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.StateDir == "" {
		cfg.StateDir = "/var/lib/csd/netsvc"
	}
	if cfg.KeyfileDir == "" {
		cfg.KeyfileDir = DefaultKeyfileDir
	}
	if cfg.MaxProfiles <= 0 {
		cfg.MaxProfiles = DefaultMaxProfiles
	}
	m := &Manager{cfg: cfg, nm: nm{r: cfg.Runner}, log: cfg.Log}
	if _, err := sys.LoadJSON(cfg.FS, m.statePath(), &m.st); err != nil {
		m.log.Error("unreadable wificlient state; starting empty", "err", err)
		m.st = stateFile{}
	}
	m.st.Roaming.defaults()
	return m
}

func (m *Manager) statePath() string   { return path.Join(m.cfg.StateDir, "wificlient.json") }
func (m *Manager) pendingPath() string { return path.Join(m.cfg.StateDir, "wificlient-pending.json") }
func (m *Manager) keyfilePath(uuid string) string {
	return path.Join(m.cfg.KeyfileDir, csdFileName(uuid))
}

func (m *Manager) saveStateLocked() error {
	if err := m.cfg.FS.MkdirAll(m.cfg.StateDir, 0o700); err != nil {
		return err
	}
	return sys.SaveJSON(m.cfg.FS, m.statePath(), m.st, 0o600)
}

func (m *Manager) isManaged(uuid string) bool { return slices.Contains(m.st.Managed, uuid) }

func (m *Manager) addManagedLocked(uuid string) {
	if !m.isManaged(uuid) {
		m.st.Managed = append(m.st.Managed, uuid)
	}
}

func (m *Manager) dropManagedLocked(uuid string) {
	m.st.Managed = slices.DeleteFunc(m.st.Managed, func(s string) bool { return s == uuid })
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// mutCtx detaches a mutation from the HTTP request: switching networks can
// drop the very connection the request came in on, and cancelling nmcli
// mid-activation must not happen.
func mutCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
}

func wrapNM(op string, err error) error {
	if err == nil {
		return nil
	}
	if _, ok := err.(*contracts.Error); ok {
		return err
	}
	return unavailable("%s: %v", op, err)
}

// ------------------------------------------------------------------ reads

// snapshotView is one consistent read of NM state.
type snapshotView struct {
	profiles []Profile
	devices  []devRow
}

func (v snapshotView) byID(id string) (Profile, bool) {
	for _, p := range v.profiles {
		if p.ID == id {
			return p, true
		}
	}
	return Profile{}, false
}

func (v snapshotView) wifiDevices() []string {
	var out []string
	for _, d := range v.devices {
		if d.Type == "wifi" {
			out = append(out, d.Device)
		}
	}
	return out
}

// activeOn returns the profile active on dev.
func (v snapshotView) activeOn(dev string) (Profile, bool) {
	for _, p := range v.profiles {
		if p.Active && p.ActiveDevice == dev {
			return p, true
		}
	}
	return Profile{}, false
}

func (m *Manager) view(ctx context.Context) (snapshotView, error) {
	var v snapshotView
	rows, err := m.nm.connections(ctx)
	if err != nil {
		return v, wrapNM("list connections", err)
	}
	if v.devices, err = m.nm.devices(ctx); err != nil {
		return v, wrapNM("list devices", err)
	}
	for _, row := range rows {
		if !isWifiType(row.Type) {
			continue
		}
		if len(v.profiles) >= m.cfg.MaxProfiles*2 {
			break
		}
		sh, err := m.nm.show(ctx, row.UUID)
		if err != nil {
			m.log.Warn("nmcli connection show failed", "uuid", row.UUID, "err", err)
			continue
		}
		p, ok := profileFromShow(row, sh)
		if !ok {
			continue
		}
		p.Storage = storageOf(row.Filename, row.Name, m.cfg.KeyfileDir, row.UUID)
		p.Managed = p.Storage == StorageCSD && m.isManaged(row.UUID)
		if p.Managed {
			p.Name = strings.TrimPrefix(p.ConnectionID, csdIDPrefix)
			if k, err := m.readKeyfile(row.UUID); err == nil {
				p.HasPassphrase = k.PSK != ""
				if k.SSID != "" {
					p.SSID, p.SSIDHex = displaySSID(k.SSID) // exact bytes, not nmcli's rendering
				}
			}
		}
		p.IsManagement = p.Active && m.cfg.Mgmt != nil && m.cfg.Mgmt.IsManagement(p.ActiveDevice)
		v.profiles = append(v.profiles, p)
	}
	sort.SliceStable(v.profiles, func(i, j int) bool {
		if v.profiles[i].AutoconnectPriority != v.profiles[j].AutoconnectPriority {
			return v.profiles[i].AutoconnectPriority > v.profiles[j].AutoconnectPriority
		}
		return v.profiles[i].Name < v.profiles[j].Name
	})
	return v, nil
}

func (m *Manager) readKeyfile(uuid string) (keyfile, error) {
	b, err := m.cfg.FS.ReadFile(m.keyfilePath(uuid))
	if err != nil {
		return keyfile{}, err
	}
	return parseKeyfile(string(b))
}

// List returns every saved Wi-Fi client profile, highest priority first.
func (m *Manager) List(ctx context.Context) ([]Profile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, err := m.view(ctx)
	return v.profiles, err
}

// Get returns one profile by UUID.
func (m *Manager) Get(ctx context.Context, id string) (Profile, error) {
	if !sys.ValidID(id) {
		return Profile{}, invalid("invalid profile id")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	v, err := m.view(ctx)
	if err != nil {
		return Profile{}, err
	}
	p, ok := v.byID(id)
	if !ok {
		return Profile{}, notFound("no Wi-Fi profile %s", id)
	}
	return p, nil
}

// ------------------------------------------------------------------ writes

// Options are the safety options of a mutation.
type Options struct {
	RevertAfter contracts.Duration `json:"revert_after,omitempty"`
	// Interface selects the device for connect (default: the profile's
	// interface, or the only Wi-Fi device).
	Interface string `json:"interface,omitempty"`
}

func (m *Manager) revertWindow(d contracts.Duration) (time.Duration, error) {
	w := time.Duration(d)
	if w == 0 {
		return DefaultRevertAfter, nil
	}
	if w < MinRevertAfter || w > MaxRevertAfter {
		return 0, invalid("revert_after must be between %s and %s", MinRevertAfter, MaxRevertAfter)
	}
	return w, nil
}

// writeAndLoad writes k to its keyfile (0600) and makes NM (re)read it,
// verifying NM accepted it.
func (m *Manager) writeAndLoad(ctx context.Context, k keyfile) error {
	p := m.keyfilePath(k.UUID)
	if err := m.cfg.FS.MkdirAll(m.cfg.KeyfileDir, 0o700); err != nil {
		return unavailable("create %s: %v", m.cfg.KeyfileDir, err)
	}
	if err := m.cfg.FS.WriteFile(p, []byte(k.render()), 0o600); err != nil {
		return unavailable("write keyfile: %v", err)
	}
	if err := m.nm.load(ctx, p); err != nil {
		return wrapNM("nmcli connection load", err)
	}
	if _, err := m.nm.show(ctx, k.UUID); err != nil {
		return unavailable("NetworkManager did not accept profile %s: %v", k.UUID, err)
	}
	return nil
}

// radioBlocked reports the AP id that prevents a client profile on dev.
func (m *Manager) radioBlocked(ctx context.Context, devs []string) (string, string) {
	if m.cfg.APs == nil {
		return "", ""
	}
	var caps map[string]Radio
	for _, d := range devs {
		ap := m.cfg.APs.RadioAP(d)
		if ap == "" || ap == m.fallbackAPID() {
			continue
		}
		if caps == nil {
			caps = m.radioCaps(ctx)
		}
		if !caps[d].ConcurrentAPStation {
			return d, ap
		}
	}
	return "", ""
}

func (m *Manager) fallbackAPID() string {
	if m.cfg.Fallback == nil {
		return ""
	}
	return m.cfg.Fallback.APID()
}

func apConflict(dev, ap string) error {
	e := conflict("interface %s runs access point %s and its radio does not support AP and station at the same time (see GET /agent/v1/network/wifi/interfaces); stop the AP first", dev, ap)
	e.(*contracts.Error).Details = map[string]any{"reason": "radio_busy", "interface": dev, "ap": ap, "concurrent_ap_station": false}
	return e
}

func targetDevs(v snapshotView, iface string) []string {
	if iface != "" {
		return []string{iface}
	}
	return v.wifiDevices()
}

func (m *Manager) keyfileFor(uuid string, r ProfileRequest, psk string, prio int) keyfile {
	return keyfile{
		ID: csdIDPrefix + r.Name, UUID: uuid, Interface: r.Interface, Autoconnect: r.autoconnect(), Priority: prio,
		Metered: r.Metered, SSID: r.SSID, Hidden: r.Hidden, MAC: r.MACRandomization, Security: r.Security, PSK: psk,
		IPv4: r.IPv4, IPv6: r.IPv6,
	}
}

func (m *Manager) lowestManagedPriority(v snapshotView) int {
	lo, any := 0, false
	for _, p := range v.profiles {
		if p.Managed && (!any || p.AutoconnectPriority < lo) {
			lo, any = p.AutoconnectPriority, true
		}
	}
	if !any {
		return priorityTop
	}
	return max(lo-priorityStep, -999)
}

// Create saves a new csd-managed profile. Saving never disturbs the current
// connection (NM does not pre-empt an active connection); with
// req.Connect it is activated afterwards (guarded on management).
func (m *Manager) Create(ctx context.Context, req ProfileRequest) (ChangeResult, error) {
	ctx, cancel := mutCtx(ctx)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	id, err := m.createLocked(ctx, req, nil)
	if err != nil {
		return ChangeResult{}, err
	}
	if req.Connect {
		return m.connectLocked(ctx, id, Options{RevertAfter: req.RevertAfter, Interface: req.Interface})
	}
	p, err := m.profileLocked(ctx, id)
	if err != nil {
		return ChangeResult{}, err
	}
	return ChangeResult{Applied: true, Profile: &p}, nil
}

// createLocked creates a profile and returns its UUID. v, when given, is a
// view reused across calls (bulk import) and updated with the new profile
// so that later items see it; nil reads a fresh view.
func (m *Manager) createLocked(ctx context.Context, req ProfileRequest, v *snapshotView) (string, error) {
	if err := req.normalize(); err != nil {
		return "", err
	}
	psk := string(req.Passphrase)
	if req.Security == SecNone {
		if psk != "" {
			return "", invalid("passphrase given for an open network")
		}
	} else if err := ValidatePassphrase(req.Security, psk); err != nil {
		return "", err
	}
	if len(m.st.Managed) >= m.cfg.MaxProfiles {
		return "", contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("too many Wi-Fi profiles (max %d)", m.cfg.MaxProfiles))
	}
	if v == nil {
		fresh, err := m.view(ctx)
		if err != nil {
			return "", err
		}
		v = &fresh
	}
	for _, p := range v.profiles {
		if p.Managed && p.Name == req.Name {
			return "", conflict("a csd Wi-Fi profile named %q already exists", req.Name)
		}
	}
	if dev, ap := m.radioBlocked(ctx, targetDevs(*v, req.Interface)); dev != "" {
		return "", apConflict(dev, ap)
	}
	prio := m.lowestManagedPriority(*v)
	if req.Priority != nil {
		prio = *req.Priority
	}
	uuid := newUUID()
	k := m.keyfileFor(uuid, req, psk, prio)
	if err := m.writeAndLoad(ctx, k); err != nil {
		_ = wipe(m.cfg.FS, m.keyfilePath(uuid))
		return "", err
	}
	m.addManagedLocked(uuid)
	if err := m.saveStateLocked(); err != nil {
		_ = m.nm.delete(ctx, uuid)
		_ = wipe(m.cfg.FS, m.keyfilePath(uuid))
		m.dropManagedLocked(uuid)
		return "", unavailable("persist wificlient state: %v", err)
	}
	m.log.Info("wifi client profile created", "id", uuid, "ssid", req.SSID, "priority", prio)
	v.profiles = append(v.profiles, Profile{ID: uuid, Name: req.Name, Managed: true, AutoconnectPriority: prio})
	return uuid, nil
}

func (m *Manager) profileLocked(ctx context.Context, id string) (Profile, error) {
	v, err := m.view(ctx)
	if err != nil {
		return Profile{}, err
	}
	p, ok := v.byID(id)
	if !ok {
		return Profile{}, notFound("no Wi-Fi profile %s", id)
	}
	return p, nil
}

func (m *Manager) managedProfile(v snapshotView, id string) (Profile, error) {
	if !sys.ValidID(id) {
		return Profile{}, invalid("invalid profile id")
	}
	p, ok := v.byID(id)
	if !ok {
		return Profile{}, notFound("no Wi-Fi profile %s", id)
	}
	if !p.Managed {
		e := contracts.Errf(contracts.ErrForbidden, "profile "+id+" is not managed by csd (storage "+string(p.Storage)+"); adopt it first")
		e.Details = map[string]any{"reason": "not_managed"}
		return Profile{}, e
	}
	return p, nil
}

// connectivityChanged reports whether applying n instead of o needs a
// reactivation (anything but priority/autoconnect/name/metered).
func connectivityChanged(o, n keyfile) bool {
	o.ID, n.ID = "", ""
	o.Priority, n.Priority = 0, 0
	o.Autoconnect, n.Autoconnect = false, false
	o.Metered, n.Metered = "", ""
	return o.render() != n.render()
}

// Update replaces a csd-managed profile. Omitted passphrase keeps the
// stored one. If the profile is active and its connectivity settings change
// it is reactivated; on a management interface that is a guarded
// transaction.
func (m *Manager) Update(ctx context.Context, id string, req ProfileRequest) (ChangeResult, error) {
	ctx, cancel := mutCtx(ctx)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := req.normalize(); err != nil {
		return ChangeResult{}, err
	}
	v, err := m.view(ctx)
	if err != nil {
		return ChangeResult{}, err
	}
	p, err := m.managedProfile(v, id)
	if err != nil {
		return ChangeResult{}, err
	}
	old, err := m.readKeyfile(id)
	if err != nil {
		return ChangeResult{}, unavailable("read keyfile of %s: %v", id, err)
	}
	for _, q := range v.profiles {
		if q.Managed && q.ID != id && q.Name == req.Name {
			return ChangeResult{}, conflict("a csd Wi-Fi profile named %q already exists", req.Name)
		}
	}
	psk := string(req.Passphrase)
	switch {
	case req.Security == SecNone:
		if psk != "" {
			return ChangeResult{}, invalid("passphrase given for an open network")
		}
	case psk != "":
		if err := ValidatePassphrase(req.Security, psk); err != nil {
			return ChangeResult{}, err
		}
	default:
		psk = old.PSK
		if psk == "" {
			return ChangeResult{}, invalid("passphrase is required for %s", req.Security)
		}
		if err := ValidatePassphrase(req.Security, psk); err != nil {
			return ChangeResult{}, invalid("stored passphrase does not suit %s; supply a new one", req.Security)
		}
	}
	if req.Interface != old.Interface {
		if dev, ap := m.radioBlocked(ctx, targetDevs(v, req.Interface)); dev != "" {
			return ChangeResult{}, apConflict(dev, ap)
		}
	}
	if !req.autoconnect() && old.Autoconnect {
		if dev := m.lastForManagement(v, p); dev != "" {
			e := conflict("profile %s is the last autoconnecting network for management interface %s", p.Name, dev)
			e.(*contracts.Error).Details = map[string]any{"reason": "last_management_network", "interface": dev}
			return ChangeResult{}, e
		}
	}
	prio := old.Priority
	if req.Priority != nil {
		prio = *req.Priority
	}
	nk := m.keyfileFor(id, req, psk, prio)
	reactivate := p.Active && connectivityChanged(old, nk)
	if reactivate && p.IsManagement {
		raw, err := m.cfg.FS.ReadFile(m.keyfilePath(id))
		if err != nil {
			return ChangeResult{}, unavailable("snapshot keyfile: %v", err)
		}
		return m.guardedLocked(ctx, p.ActiveDevice, req.RevertAfter, "update Wi-Fi profile "+req.Name+" (active on management interface)",
			p.ID, []snapshot{{UUID: id, Keyfile: string(raw)}},
			func() error {
				if err := m.writeAndLoad(ctx, nk); err != nil {
					return err
				}
				return wrapNM("activate updated profile", m.nm.up(ctx, id, p.ActiveDevice))
			}, id)
	}
	if err := m.writeAndLoad(ctx, nk); err != nil {
		// Put the previous definition back.
		if rerr := m.writeAndLoad(ctx, old); rerr != nil {
			m.log.Error("restoring previous keyfile failed", "id", id, "err", rerr)
		}
		return ChangeResult{}, err
	}
	if reactivate {
		if err := m.nm.up(ctx, id, p.ActiveDevice); err != nil {
			return ChangeResult{}, wrapNM("reactivate profile", err)
		}
	}
	np, err := m.profileLocked(ctx, id)
	if err != nil {
		return ChangeResult{}, err
	}
	return ChangeResult{Applied: true, Profile: &np}, nil
}

// devsFor returns the devices a profile may run on.
func devsFor(v snapshotView, p Profile) []string {
	if p.Interface != "" {
		return []string{p.Interface}
	}
	return v.wifiDevices()
}

// lastForManagement returns the management device that would be left
// without any saved autoconnecting network if p were removed (or stopped
// autoconnecting).
func (m *Manager) lastForManagement(v snapshotView, p Profile) string {
	if m.cfg.Mgmt == nil {
		return ""
	}
	for _, dev := range devsFor(v, p) {
		if !m.cfg.Mgmt.IsManagement(dev) {
			continue
		}
		others := 0
		for _, q := range v.profiles {
			// Only profiles NM will auto-join count as a way back.
			if q.ID != p.ID && q.Autoconnect && (q.Interface == "" || q.Interface == dev) {
				others++
			}
		}
		if others == 0 {
			return dev
		}
	}
	return ""
}

// Delete removes a csd-managed profile. The last saved network of a
// management interface cannot be deleted; deleting the active management
// connection is a guarded transaction.
func (m *Manager) Delete(ctx context.Context, id string, o Options) (ChangeResult, error) {
	ctx, cancel := mutCtx(ctx)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	v, err := m.view(ctx)
	if err != nil {
		return ChangeResult{}, err
	}
	p, err := m.managedProfile(v, id)
	if err != nil {
		return ChangeResult{}, err
	}
	if dev := m.lastForManagement(v, p); dev != "" {
		e := conflict("profile %s is the last saved network for management interface %s", p.Name, dev)
		e.(*contracts.Error).Details = map[string]any{"reason": "last_management_network", "interface": dev}
		return ChangeResult{}, e
	}
	if p.IsManagement {
		raw, err := m.cfg.FS.ReadFile(m.keyfilePath(id))
		if err != nil {
			return ChangeResult{}, unavailable("snapshot keyfile: %v", err)
		}
		return m.guardedLocked(ctx, p.ActiveDevice, o.RevertAfter, "delete Wi-Fi profile "+p.Name+" (active on management interface)",
			p.ID, []snapshot{{UUID: id, Keyfile: string(raw)}},
			func() error { return m.deleteProfileLocked(ctx, id) }, "")
	}
	if err := m.deleteProfileLocked(ctx, id); err != nil {
		return ChangeResult{}, err
	}
	return ChangeResult{Applied: true}, nil
}

func (m *Manager) deleteProfileLocked(ctx context.Context, id string) error {
	if err := m.nm.delete(ctx, id); err != nil {
		return wrapNM("nmcli connection delete", err)
	}
	if err := wipe(m.cfg.FS, m.keyfilePath(id)); err != nil {
		m.log.Warn("wipe keyfile failed", "id", id, "err", err)
	}
	m.dropManagedLocked(id)
	if err := m.saveStateLocked(); err != nil {
		m.log.Error("persist wificlient state failed", "err", err)
	}
	m.log.Info("wifi client profile deleted", "id", id)
	return nil
}

func (m *Manager) pickDevice(v snapshotView, p Profile, want string) (string, error) {
	switch {
	case want != "":
		if !sys.ValidIfaceName(want) {
			return "", invalid("invalid interface %q", want)
		}
		if p.Interface != "" && p.Interface != want {
			return "", invalid("profile is bound to interface %s", p.Interface)
		}
		return want, nil
	case p.Interface != "":
		return p.Interface, nil
	}
	devs := v.wifiDevices()
	if len(devs) != 1 {
		return "", invalid("profile is not bound to an interface and there are %d Wi-Fi devices; set interface", len(devs))
	}
	return devs[0], nil
}

// Connect activates a profile now. Switching the network of a management
// interface is a guarded transaction: if the client cannot confirm through
// the new network before the deadline, the previous connection is
// reactivated.
func (m *Manager) Connect(ctx context.Context, id string, o Options) (ChangeResult, error) {
	ctx, cancel := mutCtx(ctx)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.connectLocked(ctx, id, o)
}

func (m *Manager) connectLocked(ctx context.Context, id string, o Options) (ChangeResult, error) {
	if !sys.ValidID(id) {
		return ChangeResult{}, invalid("invalid profile id")
	}
	v, err := m.view(ctx)
	if err != nil {
		return ChangeResult{}, err
	}
	p, ok := v.byID(id)
	if !ok {
		return ChangeResult{}, notFound("no Wi-Fi profile %s", id)
	}
	dev, err := m.pickDevice(v, p, o.Interface)
	if err != nil {
		return ChangeResult{}, err
	}
	if d, ap := m.radioBlocked(ctx, []string{dev}); d != "" {
		return ChangeResult{}, apConflict(d, ap)
	}
	if m.roam.apIface == dev {
		e := conflict("the offline fallback AP holds %s; saved networks are tried automatically in the next client window", dev)
		e.(*contracts.Error).Details = map[string]any{"reason": "fallback_ap_active", "interface": dev}
		return ChangeResult{}, e
	}
	cur, curOK := v.activeOn(dev)
	if curOK && cur.ID == id {
		return ChangeResult{Applied: true, Profile: &p}, nil
	}
	if m.cfg.Mgmt != nil && m.cfg.Mgmt.IsManagement(dev) {
		prev := ""
		if curOK {
			prev = cur.ID
		}
		return m.guardedLocked(ctx, dev, o.RevertAfter, "connect "+dev+" to Wi-Fi profile "+p.Name, prev, nil,
			func() error { return wrapNM("nmcli connection up", m.nm.up(ctx, id, dev)) }, id)
	}
	if err := m.nm.up(ctx, id, dev); err != nil {
		return ChangeResult{}, wrapNM("nmcli connection up", err)
	}
	np, err := m.profileLocked(ctx, id)
	if err != nil {
		return ChangeResult{}, err
	}
	return ChangeResult{Applied: true, Profile: &np}, nil
}

// Disconnect deactivates an active profile (guarded on management).
func (m *Manager) Disconnect(ctx context.Context, id string, o Options) (ChangeResult, error) {
	ctx, cancel := mutCtx(ctx)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !sys.ValidID(id) {
		return ChangeResult{}, invalid("invalid profile id")
	}
	v, err := m.view(ctx)
	if err != nil {
		return ChangeResult{}, err
	}
	p, ok := v.byID(id)
	if !ok {
		return ChangeResult{}, notFound("no Wi-Fi profile %s", id)
	}
	if !p.Active {
		return ChangeResult{}, conflict("profile %s is not active", p.Name)
	}
	if p.IsManagement {
		return m.guardedLocked(ctx, p.ActiveDevice, o.RevertAfter, "disconnect Wi-Fi profile "+p.Name+" (management interface)", id, nil,
			func() error { return wrapNM("nmcli connection down", m.nm.down(ctx, id)) }, id)
	}
	if err := m.nm.down(ctx, id); err != nil {
		return ChangeResult{}, wrapNM("nmcli connection down", err)
	}
	np, err := m.profileLocked(ctx, id)
	if err != nil {
		return ChangeResult{}, err
	}
	return ChangeResult{Applied: true, Profile: &np}, nil
}

// OrderRequest is the body of PUT /profiles/order.
type OrderRequest struct {
	// IDs lists every csd-managed profile, most preferred first.
	IDs []string `json:"ids"`
}

// Order assigns autoconnect priorities from the given order (first =
// highest: 700, 690, ...). It has no immediate effect on the current
// connection; NM uses the priorities on the next (re)connect.
func (m *Manager) Order(ctx context.Context, req OrderRequest) ([]Profile, error) {
	ctx, cancel := mutCtx(ctx)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	v, err := m.view(ctx)
	if err != nil {
		return nil, err
	}
	var managed []string
	for _, p := range v.profiles {
		if p.Managed {
			managed = append(managed, p.ID)
		}
	}
	want := slices.Clone(req.IDs)
	slices.Sort(want)
	have := slices.Clone(managed)
	slices.Sort(have)
	if !slices.Equal(want, have) {
		return nil, invalid("ids must list every csd-managed profile exactly once (%d profiles)", len(managed))
	}
	for i, id := range req.IDs {
		k, err := m.readKeyfile(id)
		if err != nil {
			return nil, unavailable("read keyfile of %s: %v", id, err)
		}
		prio := priorityTop - i*priorityStep
		if k.Priority == prio {
			continue
		}
		k.Priority = prio
		if err := m.writeAndLoad(ctx, k); err != nil {
			return nil, err
		}
	}
	v, err = m.view(ctx)
	return v.profiles, err
}

// BulkRequest is the body of POST /profiles/bulk.
type BulkRequest struct {
	Profiles []ProfileRequest `json:"profiles"`
}

// BulkItem is the per-profile outcome of a bulk import.
type BulkItem struct {
	Name  string           `json:"name"`
	ID    string           `json:"id,omitempty"`
	Error *contracts.Error `json:"error,omitempty"`
}

// Bulk creates several profiles (pre-provisioning). Items are independent;
// none is activated (connect is ignored). Order in the request is the
// priority order after the existing profiles unless priority is set.
func (m *Manager) Bulk(ctx context.Context, req BulkRequest) ([]BulkItem, error) {
	if len(req.Profiles) == 0 || len(req.Profiles) > MaxBulk {
		return nil, invalid("profiles must contain 1..%d entries", MaxBulk)
	}
	ctx, cancel := mutCtx(ctx)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	v, err := m.view(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]BulkItem, 0, len(req.Profiles))
	for _, r := range req.Profiles {
		r.Connect = false
		it := BulkItem{Name: r.Name}
		if it.Name == "" {
			it.Name = r.SSID
		}
		id, err := m.createLocked(ctx, r, &v)
		if err != nil {
			it.Error = asErr(err)
		} else {
			it.ID = id
		}
		out = append(out, it)
	}
	return out, nil
}

func asErr(err error) *contracts.Error {
	if ce, ok := err.(*contracts.Error); ok {
		return ce
	}
	return contracts.Errf(contracts.ErrInternal, err.Error())
}

// Export is the passphrase-free export document of csd profiles.
type Export struct {
	Version  int              `json:"version"`
	Profiles []ProfileRequest `json:"profiles"`
}

// Export returns every csd-managed profile as importable requests, in
// priority order, without passphrases.
func (m *Manager) Export(ctx context.Context) (Export, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, err := m.view(ctx)
	if err != nil {
		return Export{}, err
	}
	ex := Export{Version: 1, Profiles: []ProfileRequest{}}
	for _, p := range v.profiles {
		if !p.Managed {
			continue
		}
		k, err := m.readKeyfile(p.ID)
		if err != nil {
			continue
		}
		ex.Profiles = append(ex.Profiles, k.request(p.Name))
	}
	return ex, nil
}

// AdoptRequest is the body of POST /profiles/{id}/adopt.
type AdoptRequest struct {
	Name string `json:"name,omitempty"`
	// Passphrase overrides the stored PSK read from NM (optional).
	Passphrase Secret `json:"passphrase,omitempty"`
	// DisableOriginal sets connection.autoconnect=no on the original
	// (default true) so the csd copy is used from the next reconnect.
	DisableOriginal *bool `json:"disable_original,omitempty"`
	Priority        *int  `json:"priority,omitempty"`
}

// Adopt converts an external (e.g. netplan) connection into a csd-managed
// keyfile profile. The current connection is never interrupted: the copy
// gets a new UUID and is used from the next (re)connect; the original is
// only switched to autoconnect=no (the single nmcli modify csd ever issues
// on a foreign connection; with NM's netplan integration NM persists it to
// /etc/netplan/90-NM-<uuid>.yaml).
func (m *Manager) Adopt(ctx context.Context, id string, req AdoptRequest) (ChangeResult, error) {
	ctx, cancel := mutCtx(ctx)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if !sys.ValidID(id) {
		return ChangeResult{}, invalid("invalid profile id")
	}
	v, err := m.view(ctx)
	if err != nil {
		return ChangeResult{}, err
	}
	p, ok := v.byID(id)
	if !ok {
		return ChangeResult{}, notFound("no Wi-Fi profile %s", id)
	}
	if p.Managed {
		return ChangeResult{}, conflict("profile %s is already managed by csd", id)
	}
	r := ProfileRequest{
		Name: req.Name, SSID: p.SSID, SSIDHex: p.SSIDHex, Hidden: p.Hidden, Security: p.Security, Interface: p.Interface,
		IPv4: p.IPv4, IPv6: p.IPv6, Metered: p.Metered, MACRandomization: p.MACRandomization, Priority: req.Priority,
	}
	if r.Name == "" {
		r.Name = strings.TrimPrefix(p.Name, "netplan-")
	}
	if r.IPv4.Method != "manual" {
		r.IPv4 = IPv4{Method: "auto", DNS: p.IPv4.DNS}
	}
	if r.Security == SecWPA2 || r.Security == SecWPA3 {
		r.Passphrase = req.Passphrase
		if r.Passphrase == "" {
			s, err := m.nm.secret(ctx, id)
			if err != nil {
				return ChangeResult{}, wrapNM("read stored passphrase", err)
			}
			if s == "" {
				return ChangeResult{}, invalid("no stored passphrase readable for %s; supply passphrase", p.Name)
			}
			r.Passphrase = Secret(s)
		}
	}
	if r.Priority == nil {
		pr := max(p.AutoconnectPriority, m.lowestManagedPriority(v))
		r.Priority = &pr
	}
	nid, err := m.createLocked(ctx, r, &v)
	if err != nil {
		return ChangeResult{}, err
	}
	if req.DisableOriginal == nil || *req.DisableOriginal {
		if err := m.nm.setAutoconnect(ctx, id, false); err != nil {
			m.log.Warn("disable autoconnect of adopted original failed", "id", id, "err", err)
		}
	}
	np, err := m.profileLocked(ctx, nid)
	if err != nil {
		return ChangeResult{}, err
	}
	return ChangeResult{Applied: true, Profile: &np}, nil
}

// ------------------------------------------------------------------ status

// Scan lists visible networks on dev ("" = all). rescan is auto|yes|no.
func (m *Manager) Scan(ctx context.Context, dev, rescan string) ([]ScanResult, error) {
	if dev != "" && !sys.ValidIfaceName(dev) {
		return nil, invalid("invalid interface %q", dev)
	}
	switch rescan {
	case "":
		rescan = "auto"
	case "auto", "yes", "no":
	default:
		return nil, invalid("rescan must be auto, yes or no")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	res, err := m.nm.scan(ctx, dev, rescan)
	if err != nil {
		return nil, wrapNM("nmcli device wifi list", err)
	}
	v, err := m.view(ctx)
	if err == nil {
		known := map[string]string{}
		for i := len(v.profiles) - 1; i >= 0; i-- { // highest priority wins
			known[v.profiles[i].rawSSID()] = v.profiles[i].ID
		}
		for i := range res {
			res[i].Known = known[res[i].rawSSID()]
		}
		m.recordSeenLocked(v, res)
	}
	return res, nil
}

// Status reports the client state of every Wi-Fi device.
func (m *Manager) Status(ctx context.Context) (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, err := m.view(ctx)
	if err != nil {
		return Status{}, err
	}
	st := Status{Devices: []DeviceStatus{}}
	for _, dev := range v.wifiDevices() {
		st.Devices = append(st.Devices, m.deviceStatusLocked(ctx, v, dev))
	}
	return st, nil
}

func (m *Manager) deviceStatusLocked(ctx context.Context, v snapshotView, dev string) DeviceStatus {
	ds := DeviceStatus{Interface: dev, Management: m.cfg.Mgmt != nil && m.cfg.Mgmt.IsManagement(dev)}
	if m.cfg.APs != nil {
		ds.ServiceAP = m.cfg.APs.RadioAP(dev)
	}
	if sh, err := m.nm.deviceShow(ctx, dev); err == nil {
		ds.StateCode, ds.State = parseState(first(sh, "GENERAL.STATE"))
		if c := first(sh, "GENERAL.CONNECTION"); !nmEmpty(c) {
			ds.Connection = c
		}
		ds.Addresses = sh["IP4.ADDRESS"]
		if g := first(sh, "IP4.GATEWAY"); !nmEmpty(g) {
			ds.Gateway = g
		}
		ds.DNS = sh["IP4.DNS"]
	} else {
		ds.State = "unknown"
	}
	if p, ok := v.activeOn(dev); ok {
		ds.ConnectionUUID, ds.SSID = p.ID, p.SSID
	}
	if ds.StateCode == nmStateActivated {
		if res, err := m.nm.scan(ctx, dev, "no"); err == nil {
			for _, r := range res {
				if r.InUse {
					ds.BSSID, ds.Signal, ds.RateMbps = r.BSSID, r.Signal, r.RateMbps
					break
				}
			}
		}
	}
	if m.tx != nil && m.tx.Tx.Interface == dev {
		t := m.tx.Tx
		ds.Transaction = &t
	}
	return ds
}

// radioCaps returns capabilities keyed by interface (best effort).
func (m *Manager) radioCaps(ctx context.Context) map[string]Radio {
	out := map[string]Radio{}
	devRes, err := m.cfg.Runner.Run(ctx, sys.Cmd{Name: "iw", Args: []string{"dev"}})
	if err != nil {
		return out
	}
	listRes, err := m.cfg.Runner.Run(ctx, sys.Cmd{Name: "iw", Args: []string{"list"}})
	if err != nil {
		return out
	}
	phys := parseIWList(string(listRes.Stdout))
	for _, d := range parseIWDev(string(devRes.Stdout)) {
		r := Radio{Interface: d.Interface, Phy: d.Phy, MAC: d.MAC}
		if p := phys[d.Phy]; p != nil {
			r.Modes, r.Combinations, r.Bands, r.ConcurrentAPStation = p.Modes, p.Combinations, p.Bands, p.Concurrent
			r.SupportsAP = slices.Contains(p.Modes, "AP")
		}
		out[d.Interface] = r
	}
	return out
}

// Radios lists the Wi-Fi devices with their capabilities.
func (m *Manager) Radios(ctx context.Context) ([]Radio, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	devs, err := m.nm.devices(ctx)
	if err != nil {
		return nil, wrapNM("list devices", err)
	}
	caps := m.radioCaps(ctx)
	out := []Radio{}
	for _, d := range devs {
		if d.Type != "wifi" {
			continue
		}
		r := caps[d.Device]
		r.Interface, r.NMState = d.Device, d.State
		r.Management = m.cfg.Mgmt != nil && m.cfg.Mgmt.IsManagement(d.Device)
		if m.cfg.APs != nil {
			r.ServiceAP = m.cfg.APs.RadioAP(d.Device)
		}
		out = append(out, r)
	}
	return out, nil
}

// wipe zero-fills a file and removes it (missing file = nil). With the real
// OSFS the overwrite is done in place (same inode, fsynced); other FS
// implementations get a zero-filled replacement first.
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
		if err := errors.Join(werr, serr, cerr); err != nil {
			return err
		}
	} else if err := fs.WriteFile(p, zeros, 0o600); err != nil {
		return err
	}
	return fs.Remove(p)
}
