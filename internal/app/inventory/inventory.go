// Package inventory is the device fingerprinting runtime (§22, §23).
//
// It watches all broker serial/SSH/Telnet sessions, with or without a linked
// device (serial adapter → device, SSH/Telnet profile → device), through a non-interactive SYSTEM
// attachment, feeds RX into a bounded vendor.Stream and merges confident
// results into the device inventory. Locked and manually set fields are never
// overwritten; there is no history of inventory changes (§22 excludes it).
//
// Active probing (sending read-only commands such as "get system status")
// only happens through an explicit Identify call and only when the device or
// adapter setting allows it. Probes are sent through the broker's normal
// Send path with Source=SYSTEM, so the risk pipeline still applies.
//
// The package imports only the standard library, internal/contracts and
// internal/app/vendor; everything else is reached through the narrow
// interfaces below.
package inventory

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DeviceStore reads and writes devices. *db.DeviceRepo satisfies it.
type DeviceStore interface {
	Get(ctx context.Context, id string) (contracts.Device, error)
	// ApplyFingerprint merges non-empty values into unlocked fields with
	// source "fingerprint". The runtime only passes fields that
	// vendor.ApplyInventory reported as changed, so manual fields stay intact.
	ApplyFingerprint(ctx context.Context, id string, fp contracts.DeviceInventory) (contracts.Device, error)
	// Update replaces name, inventory and labels (Groups nil = keep membership).
	Update(ctx context.Context, dv contracts.Device) (contracts.Device, error)
}

// SessionSource is the subset of contracts.Broker the runtime uses. Pass a
// broker whose Send goes through the risk pipeline.
type SessionSource interface {
	ListSessions(ctx context.Context) ([]contracts.Session, error)
	GetSession(ctx context.Context, id string) (contracts.Session, error)
	Attach(ctx context.Context, id string, p contracts.Principal, fromSeq uint64, interactive bool) (contracts.Subscription, error)
	Send(ctx context.Context, id string, req contracts.TXRequest) error
}

// DeviceResolver maps a session to the device (and adapter, for serial
// sessions) it is connected to. An empty deviceID means "no device".
type DeviceResolver interface {
	ResolveDevice(ctx context.Context, s contracts.Session) (deviceID, adapterID string, err error)
}

// EventPublisher publishes system events. events.Publisher satisfies it.
type EventPublisher interface {
	Publish(ctx context.Context, ev contracts.Event) (contracts.Event, error)
}

// SettingsStore is a JSON key/value store. *db.SettingsRepo satisfies it.
// Get must return a contracts.Error with code not_found for missing keys.
type SettingsStore interface {
	Get(ctx context.Context, key string, out any) error
	Set(ctx context.Context, key string, v any) error
}

// Clock abstracts time for tests.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
	NewTicker(d time.Duration) Ticker
}

// Ticker is the subset of *time.Ticker used.
type Ticker interface {
	C() <-chan time.Time
	Stop()
}

type realClock struct{}

func (realClock) Now() time.Time                         { return time.Now().UTC() }
func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }
func (realClock) NewTicker(d time.Duration) Ticker       { return realTicker{time.NewTicker(d)} }

type realTicker struct{ t *time.Ticker }

func (t realTicker) C() <-chan time.Time { return t.t.C }
func (t realTicker) Stop()               { t.t.Stop() }

// Options configures the Service.
type Options struct {
	Registry func() *vendor.Registry // required; e.g. (*vendor.Store).Registry
	Devices  DeviceStore             // required
	Sessions SessionSource           // required
	Resolver DeviceResolver          // required
	Events   EventPublisher          // optional
	Settings SettingsStore           // optional; default in-memory
	Catalog  DeviceCatalog           // optional; with Adapters enables auto-creating devices
	Adapters AdapterLinker           // optional; with Catalog enables auto-creating devices
	Logger   *slog.Logger
	Clock    Clock

	MaxSessions    int           // max concurrently watched sessions (default 64)
	MinConfidence  float64       // apply threshold (default 0.6)
	Window         int           // vendor.Stream line window (default 4096)
	MaxBytes       int64         // RX budget per watch run (default 256 KiB)
	StableBytes    int64         // stop once confident and unchanged for this many bytes (default 32 KiB)
	EvalInterval   time.Duration // result evaluation period while data arrives (default 1s)
	ResyncInterval time.Duration // ListSessions reconcile period (default 30s)
	ProbeGap       time.Duration // delay between probes (default 500ms)
	MaxProbes      int           // max probes per Identify (default 8)

	// Perpetual prompt tracking (after the full fingerprint has settled).
	HostnameConfirm int           // consecutive differing prompts before the hostname is updated (default 2)
	ForeignConfirm  int           // consecutive prompts of another vendor's shape before re-fingerprinting (default 3)
	RearmCooldown   time.Duration // minimum time between two automatic re-fingerprints (default 30s)
}

func (o *Options) defaults() {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Clock == nil {
		o.Clock = realClock{}
	}
	if o.Settings == nil {
		o.Settings = NewMemSettings(1024)
	}
	if o.MaxSessions <= 0 {
		o.MaxSessions = 64
	}
	if o.MinConfidence <= 0 {
		o.MinConfidence = 0.6
	}
	if o.Window <= 0 {
		o.Window = 4096
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = 256 << 10
	}
	if o.StableBytes <= 0 {
		o.StableBytes = 32 << 10
	}
	if o.EvalInterval <= 0 {
		o.EvalInterval = time.Second
	}
	if o.ResyncInterval <= 0 {
		o.ResyncInterval = 30 * time.Second
	}
	if o.ProbeGap <= 0 {
		o.ProbeGap = 500 * time.Millisecond
	}
	if o.MaxProbes <= 0 {
		o.MaxProbes = 8
	}
	if o.HostnameConfirm <= 0 {
		o.HostnameConfirm = 2
	}
	if o.ForeignConfirm <= 0 {
		o.ForeignConfirm = 3
	}
	if o.RearmCooldown == 0 {
		o.RearmCooldown = 30 * time.Second
	}
}

// Event category and type emitted on inventory changes.
const (
	EventCategory = "inventory"
	EventUpdated  = "inventory.updated"

	// EventHostnameChanged: the live prompt (or a re-fingerprint) showed a new
	// hostname; Data has "from" and "to".
	EventHostnameChanged = "inventory.hostname_changed"
	// EventDeviceRenamed: an auto-named device followed its hostname; Data has
	// "from" and "to".
	EventDeviceRenamed = "inventory.device_renamed"
	// EventDeviceMismatch: different equipment (serial) than the linked device
	// appeared on the adapter.
	EventDeviceMismatch = "inventory.device_mismatch"
)

// Inventory field names accepted by SetField (same as the JSON names).
var fieldNames = []string{"vendor", "platform", "hostname", "model", "serial", "version", "ha_role"}

func fieldPtr(inv *contracts.DeviceInventory, name string) *contracts.InventoryField {
	switch name {
	case "vendor":
		return &inv.Vendor
	case "platform":
		return &inv.Platform
	case "hostname":
		return &inv.Hostname
	case "model":
		return &inv.Model
	case "serial":
		return &inv.Serial
	case "version":
		return &inv.Version
	case "ha_role":
		return &inv.HARole
	}
	return nil
}

// Watch states.
const (
	StateWatching  = "watching"  // attached and feeding RX
	StateStable    = "stable"    // full fingerprint settled; only prompts are tracked
	StateExhausted = "exhausted" // full fingerprint budget used up; only prompts are tracked
	StateStopped   = "stopped"   // detached: subscription ended or attach failed
)

// Service is the fingerprinting runtime.
type Service struct {
	o      Options
	base   context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	watchers map[string]*watcher // by session id
	linkMu   sync.Mutex          // serialises auto-create/link decisions
	closed   bool
	wg       sync.WaitGroup

	skipped atomic.Uint64 // sessions not watched because MaxSessions was reached
}

// New validates opts and returns a Service. Call Run to reconcile sessions
// periodically, or Watch/Unwatch from session lifecycle hooks.
func New(o Options) (*Service, error) {
	if o.Registry == nil || o.Devices == nil || o.Sessions == nil || o.Resolver == nil {
		return nil, errors.New("inventory: Registry, Devices, Sessions and Resolver are required")
	}
	o.defaults()
	base, cancel := context.WithCancel(context.Background())
	return &Service{o: o, base: base, cancel: cancel, watchers: map[string]*watcher{}}, nil
}

// Skipped returns how many watch requests were refused by MaxSessions.
func (s *Service) Skipped() uint64 { return s.skipped.Load() }

// Run reconciles watched sessions with the broker every ResyncInterval until
// ctx ends, then stops all watchers.
func (s *Service) Run(ctx context.Context) error {
	defer s.Close()
	s.Reconcile(ctx)
	t := s.o.Clock.NewTicker(s.o.ResyncInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C():
			s.Reconcile(ctx)
		}
	}
}

// Close stops all watchers and waits for them.
func (s *Service) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.cancel()
	s.wg.Wait()
}

// Reconcile watches every open serial/SSH/Telnet session and forgets watchers
// whose session is gone or closed.
func (s *Service) Reconcile(ctx context.Context) {
	list, err := s.o.Sessions.ListSessions(ctx)
	if err != nil {
		s.o.Logger.Warn("inventory: list sessions", "err", err)
		return
	}
	open := make(map[string]bool, len(list))
	for _, sess := range list {
		if sess.State == contracts.SessionClosed {
			continue
		}
		open[sess.ID] = true
		if _, err := s.Watch(ctx, sess); err != nil {
			s.o.Logger.Debug("inventory: watch", "session", sess.ID, "err", err)
		}
	}
	s.mu.Lock()
	var gone []string
	for id := range s.watchers {
		if !open[id] {
			gone = append(gone, id)
		}
	}
	s.mu.Unlock()
	for _, id := range gone {
		s.Unwatch(id)
	}
}

func watchable(k contracts.SessionKind) bool {
	return k == contracts.KindSerial || k == contracts.KindSSH || k == contracts.KindTelnet
}

// Watch starts fingerprinting sess, with or without a linked device (a
// session without one is identified into the adapter's persisted result and
// may get a device auto-created). It reports whether the session is (now)
// watched. Re-watching a session whose device is unchanged is a no-op; a
// device linked or unlinked meanwhile keeps the evidence, a different device
// restarts the watcher.
func (s *Service) Watch(ctx context.Context, sess contracts.Session) (bool, error) {
	if !watchable(sess.Kind) || sess.State == contracts.SessionClosed {
		return false, nil
	}
	devID, adID, err := s.o.Resolver.ResolveDevice(ctx, sess)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false, contracts.Errf(contracts.ErrUnavailable, "inventory service closed")
	}
	old := s.watchers[sess.ID]
	s.mu.Unlock()
	if old != nil {
		cur := old.devID()
		if cur != devID && cur != "" && devID != "" {
			s.Unwatch(sess.ID)
		} else {
			if cur != devID {
				var inv contracts.DeviceInventory
				if devID != "" {
					dev, err := s.o.Devices.Get(ctx, devID)
					if err != nil {
						return false, err
					}
					inv = dev.Inventory
				}
				old.setDevice(devID, inv)
			}
			// A run that ended because the subscription failed (broker
			// restart, attach error) is resumed; stable and exhausted runs
			// stay detached until Identify.
			if old.stoppedUnexpectedly() {
				if err := old.start(); err != nil {
					s.o.Logger.Debug("inventory: re-attach", "session", sess.ID, "err", err)
				}
			}
			return true, nil
		}
	}
	var inv contracts.DeviceInventory
	if devID != "" {
		dev, err := s.o.Devices.Get(ctx, devID)
		if err != nil {
			return false, err
		}
		inv = dev.Inventory
	}
	w := s.newWatcher(sess, devID, adID, inv)
	if adID != "" {
		if id, ok := s.loadIdentified(ctx, adID); ok {
			w.ident = id
		}
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false, contracts.Errf(contracts.ErrUnavailable, "inventory service closed")
	}
	if cur := s.watchers[sess.ID]; cur != nil {
		s.mu.Unlock()
		return true, nil // lost a race with a concurrent Watch
	}
	if len(s.watchers) >= s.o.MaxSessions {
		s.mu.Unlock()
		s.skipped.Add(1)
		return false, contracts.Errf(contracts.ErrResourceLimit, "inventory: max watched sessions reached")
	}
	s.watchers[sess.ID] = w
	s.mu.Unlock()
	if err := w.start(); err != nil {
		s.o.Logger.Warn("inventory: attach", "session", sess.ID, "err", err)
	}
	return true, nil
}

// Unwatch stops and forgets the watcher of sessionID.
func (s *Service) Unwatch(sessionID string) {
	s.mu.Lock()
	w := s.watchers[sessionID]
	delete(s.watchers, sessionID)
	s.mu.Unlock()
	if w != nil {
		w.stop()
	}
}

func (s *Service) watcher(sessionID string) *watcher {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.watchers[sessionID]
}

func (s *Service) watchersFor(deviceID string) []*watcher {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*watcher
	for _, w := range s.watchers {
		if w.devID() == deviceID {
			out = append(out, w)
		}
	}
	return out
}

// VendorInfo is the vendor selection for a session (terminal highlight and
// autocomplete).
type VendorInfo struct {
	SessionID  string  `json:"session_id"`
	DeviceID   string  `json:"device_id,omitempty"`
	Vendor     string  `json:"vendor,omitempty"`
	Platform   string  `json:"platform,omitempty"`
	Hostname   string  `json:"hostname,omitempty"`
	Confidence float64 `json:"confidence"`
	// Source: "manual" (device override), "fingerprint" (live detection),
	// "inventory" (stored inventory) or "none".
	Source string `json:"source"`
	State  string `json:"state,omitempty"` // watcher state
	// LastSeen is when the equipment was last observed (identification or a
	// live prompt).
	LastSeen time.Time `json:"last_seen,omitzero"`
	Bytes    int64     `json:"bytes,omitempty"` // RX bytes evaluated in the current run
}

// Vendor sources.
const (
	SourceManual      = "manual"
	SourceFingerprint = "fingerprint"
	SourceInventory   = "inventory"
	SourceNone        = "none"
)

// override returns the manual vendor/platform of inv: a field counts as an
// override when it is set manually or locked with a value.
func override(inv contracts.DeviceInventory) (vendorID, platform string) {
	isOv := func(f contracts.InventoryField) bool {
		return f.Value != "" && (f.Source == SourceManual || f.Locked)
	}
	if isOv(inv.Vendor) {
		vendorID, platform = inv.Vendor.Value, inv.Platform.Value
	}
	return vendorID, platform
}

// selectVendor applies the selection priority: manual override, then a
// confident live result, then the stored inventory.
func selectVendor(inv contracts.DeviceInventory, live vendor.FingerprintResult, minConf float64) (v, p string, conf float64, src string) {
	if ov, op := override(inv); ov != "" {
		return ov, op, 1, SourceManual
	}
	if live.Vendor != "" && live.Confidence >= minConf {
		pl := ""
		if live.PlatformConfidence >= minConf {
			pl = live.Platform
		}
		return live.Vendor, pl, live.Confidence, SourceFingerprint
	}
	if inv.Vendor.Value != "" {
		return inv.Vendor.Value, inv.Platform.Value, 0, SourceInventory
	}
	return "", "", 0, SourceNone
}

// VendorFor returns the vendor selection for a watched session. Unwatched
// sessions yield Source "none"; see VendorForContext for a resolving lookup.
func (s *Service) VendorFor(sessionID string) VendorInfo {
	w := s.watcher(sessionID)
	if w == nil {
		return VendorInfo{SessionID: sessionID, Source: SourceNone}
	}
	return w.info()
}

// VendorForContext is VendorFor with a fallback for unwatched sessions: the
// session's device is resolved and its stored inventory is used.
func (s *Service) VendorForContext(ctx context.Context, sessionID string) (VendorInfo, error) {
	if w := s.watcher(sessionID); w != nil {
		return w.info(), nil
	}
	sess, err := s.o.Sessions.GetSession(ctx, sessionID)
	if err != nil {
		return VendorInfo{}, err
	}
	vi := VendorInfo{SessionID: sessionID, Source: SourceNone}
	if !watchable(sess.Kind) {
		return vi, nil
	}
	devID, adID, err := s.o.Resolver.ResolveDevice(ctx, sess)
	if err != nil {
		return vi, err
	}
	var inv contracts.DeviceInventory
	if devID != "" {
		dev, err := s.o.Devices.Get(ctx, devID)
		if err != nil {
			return vi, err
		}
		inv = dev.Inventory
		vi.DeviceID = devID
	}
	var ident Identified
	if adID != "" {
		ident, _ = s.loadIdentified(ctx, adID)
	}
	fillInfo(&vi, inv, vendor.FingerprintResult{}, ident, s.o.MinConfidence)
	return vi, nil
}

// fillInfo sets vi's vendor, platform, hostname, confidence and source from
// the manual override, the live result, the stored inventory and the
// persisted per-adapter identification (in that priority).
func fillInfo(vi *VendorInfo, inv contracts.DeviceInventory, live vendor.FingerprintResult, ident Identified, minConf float64) {
	vi.Vendor, vi.Platform, vi.Confidence, vi.Source = selectVendor(inv, live, minConf)
	if vi.Source == SourceNone && ident.Vendor != "" {
		vi.Vendor, vi.Platform, vi.Confidence, vi.Source = ident.Vendor, ident.Platform, ident.Confidence, SourceInventory
	}
	switch {
	case vi.Source == SourceFingerprint && live.Fields[vendor.FieldHostname].Value != "":
		vi.Hostname = live.Fields[vendor.FieldHostname].Value
	case inv.Hostname.Value != "":
		vi.Hostname = inv.Hostname.Value
	case vi.Source != SourceManual:
		vi.Hostname = ident.Hostname
	}
}

// ---- settings ----

// DeviceSettings are per-device (or per-adapter) fingerprinting settings.
type DeviceSettings struct {
	// AllowActiveProbe permits read-only command probes on Identify.
	AllowActiveProbe bool `json:"allow_active_probe"`
	// NoAutoLink stops the runtime from auto-creating/linking a device for
	// this adapter (set it after unlinking a device on purpose).
	NoAutoLink bool `json:"no_auto_link,omitempty"`
}

func deviceKey(id string) string  { return "inventory.device." + id }
func adapterKey(id string) string { return "inventory.adapter." + id }

func (s *Service) getSettings(ctx context.Context, key string) (DeviceSettings, error) {
	var ds DeviceSettings
	err := s.o.Settings.Get(ctx, key, &ds)
	var ce *contracts.Error
	if errors.As(err, &ce) && ce.Code == contracts.ErrNotFound {
		return DeviceSettings{}, nil
	}
	return ds, err
}

// DeviceSettings returns the settings of a device (defaults when unset).
func (s *Service) DeviceSettings(ctx context.Context, deviceID string) (DeviceSettings, error) {
	return s.getSettings(ctx, deviceKey(deviceID))
}

// SetDeviceSettings stores the settings of a device.
func (s *Service) SetDeviceSettings(ctx context.Context, deviceID string, ds DeviceSettings) error {
	if _, err := s.o.Devices.Get(ctx, deviceID); err != nil {
		return err
	}
	return s.o.Settings.Set(ctx, deviceKey(deviceID), ds)
}

// AdapterSettings returns the settings of an adapter (defaults when unset).
func (s *Service) AdapterSettings(ctx context.Context, adapterID string) (DeviceSettings, error) {
	return s.getSettings(ctx, adapterKey(adapterID))
}

// SetAdapterSettings stores the settings of an adapter.
func (s *Service) SetAdapterSettings(ctx context.Context, adapterID string, ds DeviceSettings) error {
	if adapterID == "" {
		return contracts.Errf(contracts.ErrInvalid, "adapter id required")
	}
	return s.o.Settings.Set(ctx, adapterKey(adapterID), ds)
}

// activeAllowed reports whether the device or the adapter allows active probes.
func (s *Service) activeAllowed(ctx context.Context, deviceID, adapterID string) (bool, error) {
	ds, err := s.DeviceSettings(ctx, deviceID)
	if err != nil || ds.AllowActiveProbe {
		return ds.AllowActiveProbe, err
	}
	if adapterID == "" {
		return false, nil
	}
	as, err := s.AdapterSettings(ctx, adapterID)
	return as.AllowActiveProbe, err
}

// MemSettings is a bounded in-memory SettingsStore holding JSON documents
// (objects and booleans).
type MemSettings struct {
	mu  sync.Mutex
	max int
	m   map[string][]byte
}

// NewMemSettings returns a store holding at most max keys.
func NewMemSettings(max int) *MemSettings {
	return &MemSettings{max: max, m: map[string][]byte{}}
}

// Get implements SettingsStore.
func (m *MemSettings) Get(_ context.Context, key string, out any) error {
	m.mu.Lock()
	b, ok := m.m[key]
	m.mu.Unlock()
	if !ok {
		return contracts.Errf(contracts.ErrNotFound, "setting "+key+" not found")
	}
	if err := json.Unmarshal(b, out); err != nil {
		return contracts.Errf(contracts.ErrInvalid, "unsupported setting type")
	}
	return nil
}

// Set implements SettingsStore.
func (m *MemSettings) Set(_ context.Context, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil || len(b) == 0 || (b[0] != '{' && b[0] != 't' && b[0] != 'f') {
		return contracts.Errf(contracts.ErrInvalid, "unsupported setting type")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.m[key]; !exists && len(m.m) >= m.max {
		return contracts.Errf(contracts.ErrResourceLimit, "settings store full")
	}
	m.m[key] = b
	return nil
}

// ---- manual edits ----

// FieldUpdate is a manual change of one inventory field. Nil members are
// left unchanged. An empty Value clears the field (and its manual source) so
// fingerprinting may fill it again unless it is locked.
type FieldUpdate struct {
	Value  *string `json:"value"`
	Locked *bool   `json:"locked"`
}

const maxValueLen = 128

func validValue(v string) bool {
	if len(v) > maxValueLen {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// SetField applies a manual change to one inventory field and emits an
// inventory.updated event.
func (s *Service) SetField(ctx context.Context, deviceID, field string, u FieldUpdate, p contracts.Principal) (contracts.Device, error) {
	if u.Value == nil && u.Locked == nil {
		return contracts.Device{}, contracts.Errf(contracts.ErrInvalid, "value or locked required")
	}
	if u.Value != nil {
		v := strings.TrimSpace(*u.Value)
		if !validValue(v) {
			return contracts.Device{}, contracts.Errf(contracts.ErrInvalid, "value too long or contains control characters")
		}
		u.Value = &v
	}
	dev, err := s.o.Devices.Get(ctx, deviceID)
	if err != nil {
		return dev, err
	}
	f := fieldPtr(&dev.Inventory, field)
	if f == nil {
		return contracts.Device{}, contracts.Errf(contracts.ErrInvalid, "unknown inventory field "+field)
	}
	if u.Value != nil {
		if *u.Value == "" {
			f.Value, f.Source = "", ""
		} else {
			f.Value, f.Source = *u.Value, SourceManual
		}
	}
	if u.Locked != nil {
		f.Locked = *u.Locked
	}
	dev.Groups = nil
	out, err := s.o.Devices.Update(ctx, dev)
	if err != nil {
		return out, err
	}
	for _, w := range s.watchersFor(deviceID) {
		w.setInventory(out.Inventory)
	}
	nf := *fieldPtr(&out.Inventory, field)
	src := p.Source
	if src == "" {
		src = contracts.SourceREST
	}
	s.publish(ctx, contracts.Event{
		Severity: "info", Category: EventCategory, Type: EventUpdated,
		Message:  "inventory field " + field + " set manually on " + out.Name,
		DeviceID: deviceID, Source: src,
		Data: map[string]any{
			"origin": SourceManual, "changed": []string{field},
			"fields": map[string]any{field: map[string]any{"value": nf.Value, "source": nf.Source, "locked": nf.Locked}},
		},
	})
	return out, nil
}

func (s *Service) publish(ctx context.Context, ev contracts.Event) {
	if s.o.Events == nil {
		return
	}
	if ev.TS.IsZero() {
		ev.TS = s.o.Clock.Now()
	}
	if _, err := s.o.Events.Publish(ctx, ev); err != nil {
		s.o.Logger.Warn("inventory: publish event", "type", ev.Type, "err", err)
	}
}

// InventoryView is the GET inventory response.
type InventoryView struct {
	DeviceID  string                    `json:"device_id"`
	Name      string                    `json:"name"`
	Inventory contracts.DeviceInventory `json:"inventory"`
	Settings  DeviceSettings            `json:"settings"`
	Sessions  []SessionView             `json:"sessions"`
}

// SessionView is the live fingerprint state of one watched session.
type SessionView struct {
	VendorInfo
	Result vendor.FingerprintResult `json:"result"`
}

// Inventory returns the device inventory with live session state.
func (s *Service) Inventory(ctx context.Context, deviceID string) (InventoryView, error) {
	dev, err := s.o.Devices.Get(ctx, deviceID)
	if err != nil {
		return InventoryView{}, err
	}
	ds, err := s.DeviceSettings(ctx, deviceID)
	if err != nil {
		return InventoryView{}, err
	}
	v := InventoryView{DeviceID: dev.ID, Name: dev.Name, Inventory: dev.Inventory, Settings: ds, Sessions: []SessionView{}}
	for _, w := range s.watchersFor(deviceID) {
		v.Sessions = append(v.Sessions, SessionView{VendorInfo: w.info(), Result: w.result()})
	}
	sortSessions(v.Sessions)
	return v, nil
}

func sortSessions(v []SessionView) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j].SessionID < v[j-1].SessionID; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

// ---- resolver ----

// AdapterGetter loads adapters. *db.AdapterRepo satisfies it.
type AdapterGetter interface {
	Get(ctx context.Context, id string) (contracts.Adapter, error)
}

// ProfileDeviceFunc returns the device id an SSH/Telnet profile points to
// ("" = none).
type ProfileDeviceFunc func(ctx context.Context, kind contracts.SessionKind, profileID string) (string, error)

// Resolver is the default DeviceResolver: serial sessions map through the
// adapter's DeviceID, SSH/Telnet sessions through Profiles.
type Resolver struct {
	Adapters AdapterGetter
	Profiles ProfileDeviceFunc // optional
}

// ResolveDevice implements DeviceResolver.
func (r Resolver) ResolveDevice(ctx context.Context, s contracts.Session) (string, string, error) {
	switch s.Kind {
	case contracts.KindSerial:
		if r.Adapters == nil {
			return "", "", nil
		}
		a, err := r.Adapters.Get(ctx, s.Target)
		if err != nil {
			return "", "", err
		}
		return a.DeviceID, a.ID, nil
	case contracts.KindSSH, contracts.KindTelnet:
		if r.Profiles == nil {
			return "", "", nil
		}
		id, err := r.Profiles(ctx, s.Kind, s.Target)
		return id, "", err
	}
	return "", "", nil
}
