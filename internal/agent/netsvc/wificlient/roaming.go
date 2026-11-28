package wificlient

import (
	"context"
	"net/netip"
	"path"
	"slices"
	"sort"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Roaming: NetworkManager itself picks the network. With every csd profile
// at autoconnect=yes and autoconnect-retries=0 (retry forever), NM
// activates, on boot and whenever the device becomes disconnected (current
// network gone), the available (visible, or hidden=yes and probed)
// profile with the highest autoconnect-priority; ties go to the most
// recently used. NM does NOT pre-empt an active connection when a
// higher-priority network comes into range. csd only orders priorities and
// reports which network would win.
//
// Offline fallback (optional, off by default): if the radio has not been
// connected to any client network for FallbackConfig.After (default 120 s,
// counted from agent start or link loss), csd starts the configured AP
// profile as a service AP (address + DHCP/DNS) on the radio so the console
// server stays reachable. If the radio cannot run AP and station
// concurrently, the AP is stopped every RetryInterval (default 5 min) for
// ClientWindow (default 60 s) while NM tries the known networks; if one
// connects the AP stays off. With AP+STA concurrency the AP runs on a
// virtual interface (<iface>ap) beside the client and is stopped once a
// client network connects.

// Fallback starts and stops the fallback service AP (implemented over
// wifiap in netsvc; see NewWifiAPFallback).
type Fallback interface {
	// APID is the id of the fallback AP as reported by APInfo.RadioAP.
	APID() string
	// Validate checks the fallback configuration (AP profile exists, ...).
	Validate(cfg FallbackConfig) error
	// Start brings the service AP up on apIface.
	Start(ctx context.Context, cfg FallbackConfig, apIface, passphrase string) error
	Stop(ctx context.Context) error
}

// FallbackConfig configures the offline fallback AP.
type FallbackConfig struct {
	Enabled bool `json:"enabled"`
	// Interface is the client radio (e.g. wlan0).
	Interface string `json:"interface,omitempty"`
	// APProfile is the id of a wifiap profile (/agent/v1/services/wifiap/profiles).
	APProfile string `json:"ap_profile,omitempty"`
	// Address is the gateway address on the fallback AP (e.g. 192.0.2.1/24).
	// The app must add a listener on it if the operator opted in.
	Address       netip.Prefix       `json:"address,omitzero"`
	RangeStart    netip.Addr         `json:"range_start,omitzero"`
	RangeEnd      netip.Addr         `json:"range_end,omitzero"`
	After         contracts.Duration `json:"after,omitempty"`          // default 120s
	RetryInterval contracts.Duration `json:"retry_interval,omitempty"` // default 5m
	ClientWindow  contracts.Duration `json:"client_window,omitempty"`  // default 60s
}

// RoamingConfig is the persisted roaming configuration.
type RoamingConfig struct {
	Fallback FallbackConfig `json:"fallback"`
}

func (c *RoamingConfig) defaults() {
	f := &c.Fallback
	if f.After == 0 {
		f.After = contracts.Duration(120 * time.Second)
	}
	if f.RetryInterval == 0 {
		f.RetryInterval = contracts.Duration(5 * time.Minute)
	}
	if f.ClientWindow == 0 {
		f.ClientWindow = contracts.Duration(60 * time.Second)
	}
}

// RoamingUpdate is the body of PUT /network/wifi/roaming.
type RoamingUpdate struct {
	Fallback FallbackConfig `json:"fallback"`
	// APPassphrase, when set, is stored agent-side (0600) so the fallback
	// AP can start while the app/vault is unreachable. Without it the
	// SecretSource (app vault) is asked at fallback time.
	APPassphrase      Secret `json:"ap_passphrase,omitempty"`
	ClearAPPassphrase bool   `json:"clear_ap_passphrase,omitempty"`
}

// Fallback phases.
const (
	PhaseDisabled = "disabled"
	PhaseClient   = "client"    // waiting for / connected to a client network
	PhaseAP       = "ap"        // fallback AP up
	PhaseProbe    = "probe"     // AP down briefly, NM tries known networks
	PhaseSuspend  = "suspended" // management transaction pending
)

// Candidate is a saved network in the roaming view.
type Candidate struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	SSID        string     `json:"ssid"`
	Priority    int        `json:"priority"`
	Managed     bool       `json:"managed"`
	Autoconnect bool       `json:"autoconnect"`
	Hidden      bool       `json:"hidden"`
	InRange     bool       `json:"in_range"`
	LastSeen    *time.Time `json:"last_seen,omitempty"`
	Signal      int        `json:"signal,omitempty"`
	Active      bool       `json:"active"`
}

// RoamingStatus is GET /network/wifi/roaming.
type RoamingStatus struct {
	Config          RoamingConfig `json:"config"`
	HasAPPassphrase bool          `json:"has_ap_passphrase"`
	Phase           string        `json:"phase"`
	PhaseSince      *time.Time    `json:"phase_since,omitempty"`
	Connected       bool          `json:"connected"`
	ActiveProfile   string        `json:"active_profile,omitempty"`
	// FallbackActive reports the AP is up; FallbackAddress is its gateway
	// address (for the app's optional listener).
	FallbackActive    bool         `json:"fallback_active"`
	FallbackInterface string       `json:"fallback_interface,omitempty"`
	FallbackAddress   netip.Prefix `json:"fallback_address,omitzero"`
	Concurrent        bool         `json:"concurrent_ap_station"`
	LastScan          *time.Time   `json:"last_scan,omitempty"`
	Candidates        []Candidate  `json:"candidates"`
	// WouldWin is the profile NM is expected to pick on the next
	// (re)connect: highest-priority autoconnect profile in range.
	WouldWin  string `json:"would_win,omitempty"`
	LastError string `json:"last_error,omitempty"`
}

type seenInfo struct {
	at     time.Time
	signal int
}

// maxSeen bounds the last-seen table (SSIDs of saved profiles only).
const maxSeen = 128

type roamRuntime struct {
	phase      string
	since      time.Time
	discSince  time.Time
	apIface    string
	concurrent bool
	lastErr    string
	seen       map[string]seenInfo
	lastScan   time.Time
	cancel     context.CancelFunc
	done       chan struct{}
}

func (m *Manager) secretPath() string { return path.Join(m.cfg.StateDir, "wifi-fallback.secret") }

// recordSeenLocked records scan results for saved SSIDs.
func (m *Manager) recordSeenLocked(v snapshotView, res []ScanResult) {
	if m.roam.seen == nil {
		m.roam.seen = map[string]seenInfo{}
	}
	now := m.cfg.Clock.Now()
	m.roam.lastScan = now
	saved := map[string]bool{}
	for _, p := range v.profiles {
		saved[p.rawSSID()] = true
	}
	for _, r := range res {
		key := r.rawSSID()
		if key == "" || !saved[key] {
			continue
		}
		if _, ok := m.roam.seen[key]; !ok && len(m.roam.seen) >= maxSeen {
			continue
		}
		if cur, ok := m.roam.seen[key]; ok && cur.at.Equal(now) && cur.signal >= r.Signal {
			continue
		}
		m.roam.seen[key] = seenInfo{at: now, signal: r.Signal}
	}
	for s := range m.roam.seen {
		if !saved[s] {
			delete(m.roam.seen, s)
		}
	}
}

func (f FallbackConfig) validate() error {
	if !f.Enabled {
		return nil
	}
	if !sys.ValidIfaceName(f.Interface) {
		return invalid("fallback.interface is required")
	}
	if !sys.ValidID(f.APProfile) {
		return invalid("fallback.ap_profile is required")
	}
	a := f.Address
	if !a.IsValid() || !a.Addr().Is4() || a.Bits() < 8 || a.Bits() > 30 || a.Addr() == a.Masked().Addr() {
		return invalid("fallback.address must be an IPv4 host address with prefix /8../30, e.g. 192.0.2.1/24")
	}
	for _, d := range []struct {
		name   string
		v      contracts.Duration
		lo, hi time.Duration
	}{
		{"after", f.After, 30 * time.Second, time.Hour},
		{"retry_interval", f.RetryInterval, time.Minute, 24 * time.Hour},
		{"client_window", f.ClientWindow, 20 * time.Second, 10 * time.Minute},
	} {
		if time.Duration(d.v) < d.lo || time.Duration(d.v) > d.hi {
			return invalid("fallback.%s must be between %s and %s", d.name, d.lo, d.hi)
		}
	}
	return nil
}

// fallbackSecret resolves the AP passphrase: SecretSource first, then the
// agent-side copy.
func (m *Manager) fallbackSecret(profile string) string {
	if m.cfg.SecretSource != nil {
		if s, err := m.cfg.SecretSource(profile); err == nil && s != "" {
			return s
		}
	}
	if b, err := m.cfg.FS.ReadFile(m.secretPath()); err == nil {
		return string(b)
	}
	return ""
}

// SetRoaming updates the roaming/fallback configuration.
func (m *Manager) SetRoaming(ctx context.Context, u RoamingUpdate) (RoamingStatus, error) {
	ctx, cancel := mutCtx(ctx)
	defer cancel()
	cfg := RoamingConfig{Fallback: u.Fallback}
	cfg.defaults()
	if err := cfg.Fallback.validate(); err != nil {
		return RoamingStatus{}, err
	}
	if u.APPassphrase != "" {
		if err := validateAPPass(string(u.APPassphrase)); err != nil {
			return RoamingStatus{}, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if cfg.Fallback.Enabled {
		if m.cfg.Fallback == nil {
			return RoamingStatus{}, unavailable("the fallback AP is not available on this agent")
		}
		if err := m.cfg.Fallback.Validate(cfg.Fallback); err != nil {
			return RoamingStatus{}, err
		}
		devs, err := m.nm.devices(ctx)
		if err != nil {
			return RoamingStatus{}, wrapNM("list devices", err)
		}
		if !slices.ContainsFunc(devs, func(d devRow) bool { return d.Device == cfg.Fallback.Interface && d.Type == "wifi" }) {
			return RoamingStatus{}, invalid("fallback.interface %s is not a Wi-Fi device", cfg.Fallback.Interface)
		}
		have := u.APPassphrase != "" || (!u.ClearAPPassphrase && m.fallbackSecret(cfg.Fallback.APProfile) != "")
		if !have {
			return RoamingStatus{}, invalid("the fallback AP needs a passphrase: set ap_passphrase (or store it in the vault for profile %s)", cfg.Fallback.APProfile)
		}
	}
	switch {
	case u.APPassphrase != "":
		if err := m.cfg.FS.MkdirAll(m.cfg.StateDir, 0o700); err != nil {
			return RoamingStatus{}, unavailable("%v", err)
		}
		if err := m.cfg.FS.WriteFile(m.secretPath(), []byte(u.APPassphrase), 0o600); err != nil {
			return RoamingStatus{}, unavailable("store fallback passphrase: %v", err)
		}
	case u.ClearAPPassphrase || !cfg.Fallback.Enabled:
		_ = wipe(m.cfg.FS, m.secretPath())
	}
	old := m.st.Roaming
	m.st.Roaming = cfg
	if err := m.saveStateLocked(); err != nil {
		m.st.Roaming = old
		return RoamingStatus{}, unavailable("persist roaming config: %v", err)
	}
	// Restart the state machine with the new configuration.
	m.stopFallbackLocked(ctx)
	m.roam.phase, m.roam.since, m.roam.discSince = "", time.Time{}, time.Time{}
	return m.roamingStatusLocked(ctx), nil
}

func validateAPPass(p string) error {
	if len(p) < 8 || len(p) > 63 {
		return invalid("ap_passphrase must be 8..63 characters")
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] > 0x7e {
			return invalid("ap_passphrase must be printable ASCII")
		}
	}
	return nil
}

// Roaming returns the roaming status.
func (m *Manager) Roaming(ctx context.Context) (RoamingStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.roamingStatusLocked(ctx), nil
}

func (m *Manager) roamingStatusLocked(ctx context.Context) RoamingStatus {
	rs := RoamingStatus{Config: m.st.Roaming, Phase: m.roam.phase, Candidates: []Candidate{},
		Concurrent: m.roam.concurrent, LastError: m.roam.lastErr, PhaseSince: timePtr(m.roam.since), LastScan: timePtr(m.roam.lastScan)}
	if !m.st.Roaming.Fallback.Enabled {
		rs.Phase = PhaseDisabled
	} else if rs.Phase == "" {
		rs.Phase = PhaseClient
	}
	rs.HasAPPassphrase = sys.Exists(m.cfg.FS, m.secretPath())
	if m.roam.apIface != "" {
		rs.FallbackActive, rs.FallbackInterface, rs.FallbackAddress = true, m.roam.apIface, m.st.Roaming.Fallback.Address
	}
	v, err := m.view(ctx)
	if err != nil {
		rs.LastError = err.Error()
		return rs
	}
	dev := m.st.Roaming.Fallback.Interface
	if dev == "" {
		if ds := v.wifiDevices(); len(ds) == 1 {
			dev = ds[0]
		}
	}
	if p, ok := v.activeOn(dev); ok {
		rs.Connected, rs.ActiveProfile = true, p.ID
	}
	best := -1
	for _, p := range v.profiles { // already sorted by priority desc
		if dev != "" && p.Interface != "" && p.Interface != dev {
			continue
		}
		c := Candidate{ID: p.ID, Name: p.Name, SSID: p.SSID, Priority: p.AutoconnectPriority, Managed: p.Managed,
			Autoconnect: p.Autoconnect, Hidden: p.Hidden, Active: p.Active}
		if s, ok := m.roam.seen[p.rawSSID()]; ok {
			t := s.at
			c.LastSeen, c.Signal = &t, s.signal
			c.InRange = !m.roam.lastScan.IsZero() && s.at.Equal(m.roam.lastScan)
		}
		if c.InRange && c.Autoconnect && (best < 0 || c.Priority > rs.Candidates[best].Priority) {
			best = len(rs.Candidates)
		}
		rs.Candidates = append(rs.Candidates, c)
	}
	if best >= 0 {
		rs.WouldWin = rs.Candidates[best].ID
	}
	sort.SliceStable(rs.Candidates, func(i, j int) bool { return rs.Candidates[i].Priority > rs.Candidates[j].Priority })
	return rs
}

// ------------------------------------------------------- fallback machine

// connectedLocked reports whether dev is activated (state 100).
func (m *Manager) connectedLocked(ctx context.Context, dev string) bool {
	sh, err := m.nm.deviceShow(ctx, dev)
	if err != nil {
		return false
	}
	c, _ := parseState(first(sh, "GENERAL.STATE"))
	return c == nmStateActivated
}

// step advances the fallback state machine once. It is deterministic in
// now and the observed NM state, and is what the monitor loop calls.
func (m *Manager) step(ctx context.Context, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stepLocked(ctx, now)
}

func (m *Manager) stepLocked(ctx context.Context, now time.Time) {
	f := m.st.Roaming.Fallback
	if !f.Enabled || m.cfg.Fallback == nil {
		if m.roam.apIface != "" {
			m.stopFallbackLocked(ctx)
		}
		m.roam.phase = PhaseDisabled
		return
	}
	if m.tx != nil {
		return // never fight a pending management transaction
	}
	if m.roam.phase == "" || m.roam.phase == PhaseDisabled {
		m.roam.concurrent = m.radioCaps(ctx)[f.Interface].ConcurrentAPStation
		m.setPhase(PhaseClient, now)
		m.roam.discSince = now
	}
	after, retry, window := time.Duration(f.After), time.Duration(f.RetryInterval), time.Duration(f.ClientWindow)
	switch m.roam.phase {
	case PhaseClient:
		if m.connectedLocked(ctx, f.Interface) {
			m.roam.discSince = time.Time{}
			return
		}
		if m.roam.discSince.IsZero() {
			m.roam.discSince = now
		}
		if now.Sub(m.roam.discSince) >= after {
			m.startFallbackLocked(ctx, now)
		}
	case PhaseAP:
		if m.roam.concurrent {
			if m.connectedLocked(ctx, f.Interface) {
				m.stopFallbackLocked(ctx)
				m.setPhase(PhaseClient, now)
				m.roam.discSince = time.Time{}
			}
			return
		}
		if now.Sub(m.roam.since) >= retry {
			m.stopFallbackLocked(ctx)
			m.setPhase(PhaseProbe, now)
		}
	case PhaseProbe:
		if m.connectedLocked(ctx, f.Interface) {
			m.setPhase(PhaseClient, now)
			m.roam.discSince = time.Time{}
			return
		}
		if now.Sub(m.roam.since) >= window {
			m.startFallbackLocked(ctx, now)
		}
	}
}

func (m *Manager) setPhase(p string, now time.Time) {
	if m.roam.phase != p {
		m.log.Info("wifi roaming phase", "phase", p)
	}
	m.roam.phase, m.roam.since = p, now
}

func apIfaceName(dev string) string {
	n := dev + "ap"
	if len(n) > 15 {
		n = n[:15]
	}
	return n
}

func (m *Manager) startFallbackLocked(ctx context.Context, now time.Time) {
	f := m.st.Roaming.Fallback
	pass := m.fallbackSecret(f.APProfile)
	if pass == "" {
		m.roam.lastErr = "fallback AP has no passphrase (vault unreachable and none stored)"
		m.setPhase(PhaseClient, now)
		m.roam.discSince = now
		return
	}
	apIface := f.Interface
	if m.roam.concurrent {
		apIface = apIfaceName(f.Interface)
		if _, err := m.cfg.Runner.Run(ctx, sys.Cmd{Name: "iw", Args: []string{"dev", f.Interface, "interface", "add", apIface, "type", "__ap"}}); err != nil {
			m.roam.lastErr = "create AP interface: " + err.Error()
			m.setPhase(PhaseClient, now)
			m.roam.discSince = now
			return
		}
	}
	// Hand the AP interface over from NetworkManager; recorded first so a
	// crash gives it back at the next start.
	m.st.Unmanaged = appendUnique(m.st.Unmanaged, apIface)
	if m.roam.concurrent {
		m.st.Virtual = appendUnique(m.st.Virtual, apIface)
	}
	if err := m.saveStateLocked(); err != nil {
		m.log.Error("persist wificlient state failed", "err", err)
	}
	if err := m.nm.setManaged(ctx, apIface, false); err != nil {
		m.log.Warn("nmcli device set managed no failed", "dev", apIface, "err", err)
	}
	m.roam.apIface = apIface
	if m.cfg.RefreshManagement != nil {
		m.cfg.RefreshManagement()
	}
	if err := m.cfg.Fallback.Start(ctx, f, apIface, pass); err != nil {
		m.roam.lastErr = "start fallback AP: " + err.Error()
		m.log.Error("fallback AP failed to start", "err", err)
		m.stopFallbackLocked(ctx)
		m.setPhase(PhaseClient, now)
		m.roam.discSince = now
		return
	}
	m.roam.lastErr = ""
	m.setPhase(PhaseAP, now)
	m.log.Warn("no known Wi-Fi network connected; fallback AP started", "interface", apIface, "address", f.Address)
}

// stopFallbackLocked stops the AP (if up) and returns the radio to NM.
func (m *Manager) stopFallbackLocked(ctx context.Context) {
	if m.roam.apIface != "" && m.cfg.Fallback != nil {
		if err := m.cfg.Fallback.Stop(ctx); err != nil {
			m.log.Warn("stop fallback AP", "err", err)
		}
	}
	wasUp := m.roam.apIface != ""
	m.roam.apIface = ""
	m.releaseUnmanagedLocked(ctx)
	if wasUp && m.cfg.RefreshManagement != nil {
		m.cfg.RefreshManagement()
	}
}

// releaseUnmanagedLocked gives every radio csd took from NM back to it and
// removes virtual AP interfaces csd created.
func (m *Manager) releaseUnmanagedLocked(ctx context.Context) {
	if len(m.st.Unmanaged) == 0 && len(m.st.Virtual) == 0 {
		return
	}
	for _, dev := range m.st.Virtual {
		if !sys.ValidIfaceName(dev) {
			continue
		}
		if _, err := m.cfg.Runner.Run(ctx, sys.Cmd{Name: "iw", Args: []string{"dev", dev, "del"}}); err != nil {
			m.log.Warn("delete virtual AP interface failed", "dev", dev, "err", err)
		}
	}
	for _, dev := range m.st.Unmanaged {
		if !sys.ValidIfaceName(dev) || slices.Contains(m.st.Virtual, dev) {
			continue
		}
		if err := m.nm.setManaged(ctx, dev, true); err != nil {
			m.log.Warn("nmcli device set managed yes failed", "dev", dev, "err", err)
		}
	}
	m.st.Unmanaged, m.st.Virtual = nil, nil
	if err := m.saveStateLocked(); err != nil {
		m.log.Error("persist wificlient state failed", "err", err)
	}
}

func appendUnique(s []string, v string) []string {
	if slices.Contains(s, v) {
		return s
	}
	return append(s, v)
}

// ------------------------------------------------------------- lifecycle

// Monitor intervals.
const (
	tickInterval = 5 * time.Second
	scanInterval = 60 * time.Second
)

// Start hands radios csd left unmanaged (crash) back to NM and starts the
// monitor loop (fallback state machine + periodic cached-scan refresh for
// the roaming view). Call after RecoverPending.
func (m *Manager) Start(ctx context.Context) {
	m.mu.Lock()
	m.releaseUnmanagedLocked(ctx)
	if m.roam.cancel != nil {
		m.mu.Unlock()
		return
	}
	lctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	m.roam.cancel, m.roam.done = cancel, make(chan struct{})
	done := m.roam.done
	m.mu.Unlock()
	go m.loop(lctx, done)
}

func (m *Manager) loop(ctx context.Context, done chan struct{}) {
	defer close(done)
	var lastScan time.Time
	for {
		now := m.cfg.Clock.Now()
		if now.Sub(lastScan) >= scanInterval {
			lastScan = now
			m.refreshSeen(ctx)
		}
		m.step(ctx, now)
		select {
		case <-ctx.Done():
			return
		case <-m.cfg.Clock.After(tickInterval):
		}
	}
}

// refreshSeen reads NM's cached scan list (no rescan) into the roaming view.
func (m *Manager) refreshSeen(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.st.Managed) == 0 && !m.st.Roaming.Fallback.Enabled {
		return
	}
	res, err := m.nm.scan(ctx, "", "no")
	if err != nil {
		return
	}
	if v, err := m.view(ctx); err == nil {
		m.recordSeenLocked(v, res)
	}
}

// Close stops the monitor and the fallback AP, returning radios to NM. A
// pending transaction stays persisted and is reverted at the next start.
func (m *Manager) Close(ctx context.Context) {
	m.mu.Lock()
	cancel, done := m.roam.cancel, m.roam.done
	m.roam.cancel = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.txTimer != nil {
		m.txTimer.Stop()
		m.txTimer = nil
	}
	m.stopFallbackLocked(ctx)
}
