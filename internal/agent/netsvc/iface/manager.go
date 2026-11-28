// Package iface lists and configures host network interfaces for the csd
// host agent (§46, §47): static IPv4/IPv6 addressing, a pure-Go DHCP client,
// VLAN interfaces and link up/down. Changes that affect the management
// interface go through the ManagementGuard: they are applied as a
// transaction that reverts automatically unless confirmed, and the pending
// transaction is persisted so that a crash reverts it on the next start.
package iface

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Persist kinds used by this package.
const (
	PersistKindIface = "iface"
	PersistKindVLAN  = "vlan"
)

// Config wires a Manager to its OS seams.
type Config struct {
	Netlink    sys.Netlink
	FS         sys.FS
	Runner     sys.Runner
	Clock      sys.Clock
	Management sys.Management
	// StateDir holds the pending-transaction file (default /var/lib/csd/netsvc).
	StateDir string
	// DHCP is the DHCP client (default NewDHCPClient()).
	DHCP DHCPClient
	// Store, when set, records persistent interface/VLAN config (§79).
	Store *persist.Store
	Log   *slog.Logger
	// DefaultRevert is the auto-revert window for management changes (default 60s).
	DefaultRevert time.Duration
	// SysClassNet and RunDir override /sys/class/net and /run (tests).
	SysClassNet string
	RunDir      string
}

// Revert window bounds.
const (
	DefaultRevertAfter = 60 * time.Second
	MinRevertAfter     = 10 * time.Second
	MaxRevertAfter     = 10 * time.Minute
)

// Manager implements interface listing and configuration.
type Manager struct {
	nl            sys.Netlink
	fs            sys.FS
	runner        sys.Runner
	clock         sys.Clock
	mgmt          sys.Management
	stateDir      string
	sysRoot       string
	runDir        string
	store         *persist.Store
	log           *slog.Logger
	dhcpc         DHCPClient
	defaultRevert time.Duration

	mu      sync.Mutex // serializes all mutations and the transaction
	tx      *Transaction
	txTimer sys.Timer

	dmu  sync.Mutex
	dhcp map[string]*dhcpRun
}

// New returns a Manager. Nil seams get production defaults except Netlink,
// FS and Runner, which are required.
func New(cfg Config) *Manager {
	m := &Manager{
		nl: cfg.Netlink, fs: cfg.FS, runner: cfg.Runner, clock: cfg.Clock, mgmt: cfg.Management,
		stateDir: cfg.StateDir, sysRoot: cfg.SysClassNet, runDir: cfg.RunDir, store: cfg.Store,
		log: cfg.Log, dhcpc: cfg.DHCP, defaultRevert: cfg.DefaultRevert, dhcp: map[string]*dhcpRun{},
	}
	if m.clock == nil {
		m.clock = sys.RealClock{}
	}
	if m.mgmt == nil {
		m.mgmt = sys.NewManagementSet()
	}
	if m.stateDir == "" {
		m.stateDir = "/var/lib/csd/netsvc"
	}
	if m.sysRoot == "" {
		m.sysRoot = DefaultSysClassNet
	}
	if m.runDir == "" {
		m.runDir = "/run"
	}
	if m.log == nil {
		m.log = slog.Default()
	}
	if m.dhcpc == nil {
		m.dhcpc = NewDHCPClient()
	}
	if m.defaultRevert <= 0 {
		m.defaultRevert = DefaultRevertAfter
	}
	return m
}

// Interface is the API view of one network interface.
type Interface struct {
	Name       string         `json:"name"`
	Index      int            `json:"index"`
	Kind       Kind           `json:"kind"`
	MAC        string         `json:"mac,omitempty"`
	MTU        int            `json:"mtu"`
	AdminUp    bool           `json:"admin_up"`
	OperState  string         `json:"oper_state"`
	Addrs      []netip.Prefix `json:"addrs"`
	SpeedMbps  int            `json:"speed_mbps,omitempty"`
	Driver     string         `json:"driver,omitempty"`
	USBPath    string         `json:"usb_path,omitempty"`
	Parent     string         `json:"parent,omitempty"`
	VLANID     int            `json:"vlan_id,omitempty"`
	Management bool           `json:"management"`
	Owner      Owner          `json:"owner,omitempty"` // NetworkManager, dhcpcd, systemd-networkd, csd
	DHCP       *DHCPStatus    `json:"dhcp,omitempty"`
}

func (m *Manager) describe(ctx context.Context, l sys.Link) Interface {
	si := classify(m.fs, m.sysRoot, l)
	it := Interface{
		Name: l.Name, Index: l.Index, Kind: si.Kind, MAC: l.MAC, MTU: l.MTU, AdminUp: l.AdminUp,
		OperState: l.OperState, Addrs: slices.Clone(l.Addrs), SpeedMbps: si.SpeedMbps, Driver: si.Driver,
		USBPath: si.USBPath, Parent: l.Parent, VLANID: l.VLANID, Management: m.mgmt.IsManagement(l.Name),
	}
	if it.Addrs == nil {
		it.Addrs = []netip.Prefix{}
	}
	if st := m.dhcpStatus(l.Name); st != nil {
		it.DHCP = st
		it.Owner = OwnerCSD
	} else {
		it.Owner = m.DetectOwner(ctx, l)
	}
	return it
}

// List returns every interface.
func (m *Manager) List(ctx context.Context) ([]Interface, error) {
	links, err := m.nl.Links()
	if err != nil {
		return nil, contracts.Errf(contracts.ErrUnavailable, "list links: "+err.Error())
	}
	out := make([]Interface, 0, len(links))
	for _, l := range links {
		out = append(out, m.describe(ctx, l))
	}
	return out, nil
}

func validName(name string) error {
	if !sys.ValidIfaceName(name) {
		return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("invalid interface name %q", name))
	}
	return nil
}

func (m *Manager) link(name string) (sys.Link, error) {
	if err := validName(name); err != nil {
		return sys.Link{}, err
	}
	l, err := m.nl.LinkByName(name)
	if err != nil {
		if sys.IsNotExist(err) {
			return sys.Link{}, contracts.Errf(contracts.ErrNotFound, "interface "+name+" not found")
		}
		return sys.Link{}, contracts.Errf(contracts.ErrUnavailable, err.Error())
	}
	return l, nil
}

// Get returns one interface.
func (m *Manager) Get(ctx context.Context, name string) (Interface, error) {
	l, err := m.link(name)
	if err != nil {
		return Interface{}, err
	}
	return m.describe(ctx, l), nil
}

// Options are common to every mutating request.
type Options struct {
	// Takeover lets csd take the interface from NetworkManager/dhcpcd/networkd.
	Takeover bool `json:"takeover,omitempty"`
	// RevertAfter overrides the management auto-revert window (10s..10m).
	RevertAfter contracts.Duration `json:"revert_after,omitempty"`
	// Persistent records the configuration for restore after restart (§79).
	Persistent bool `json:"persistent,omitempty"`
}

// ChangeResult reports the outcome of a mutation.
type ChangeResult struct {
	Applied bool `json:"applied"`
	// Pending is true when the change touched the management interface and
	// must be confirmed before Transaction.Deadline or it is reverted.
	Pending     bool         `json:"pending"`
	Transaction *Transaction `json:"transaction,omitempty"`
	Interface   *Interface   `json:"interface,omitempty"`
}

func (m *Manager) revertWindow(o Options) (time.Duration, error) {
	d := time.Duration(o.RevertAfter)
	if d == 0 {
		return m.defaultRevert, nil
	}
	if d < MinRevertAfter || d > MaxRevertAfter {
		return 0, contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("revert_after must be between %s and %s", MinRevertAfter, MaxRevertAfter))
	}
	return d, nil
}

// affectsManagement reports whether changing dev (adding prefixes newAddrs)
// can cut off the management plane: dev is a management interface, or a new
// address overlaps a subnet already used by a management interface (which
// would hijack the route to the operator).
func (m *Manager) affectsManagement(dev string, newAddrs []netip.Prefix) bool {
	if m.mgmt.IsManagement(dev) {
		return true
	}
	if len(newAddrs) == 0 {
		return false
	}
	for _, name := range m.mgmt.Interfaces() {
		if name == dev {
			continue
		}
		l, err := m.nl.LinkByName(name)
		if err != nil {
			continue
		}
		for _, mp := range l.Addrs {
			if mp.Addr().IsLinkLocalUnicast() {
				continue
			}
			for _, np := range newAddrs {
				if mp.Masked().Overlaps(np.Masked()) {
					return true
				}
			}
		}
	}
	return false
}

func (m *Manager) result(ctx context.Context, dev string, tx *Transaction) ChangeResult {
	r := ChangeResult{Applied: true}
	if tx != nil {
		c := *tx
		r.Pending, r.Transaction = true, &c
	}
	if l, err := m.nl.LinkByName(dev); err == nil {
		it := m.describe(ctx, l)
		r.Interface = &it
	}
	return r
}

// StaticRequest sets static addressing on an interface. Existing global
// addresses not listed are removed (IPv6 link-local addresses are kept) and
// the csd DHCP client is stopped.
type StaticRequest struct {
	Addrs    []netip.Prefix `json:"addrs"`
	Gateway  netip.Addr     `json:"gateway,omitzero"`  // IPv4 default gateway
	Gateway6 netip.Addr     `json:"gateway6,omitzero"` // IPv6 default gateway
	Options
}

// maxAddrs bounds the number of addresses per request.
const maxAddrs = 16

func validateStatic(r StaticRequest) error {
	if len(r.Addrs) == 0 || len(r.Addrs) > maxAddrs {
		return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("addrs must contain 1..%d prefixes", maxAddrs))
	}
	var has4, has6 bool
	for _, p := range r.Addrs {
		a := p.Addr()
		if !p.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() || a.Zone() != "" {
			return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("invalid address %s", p))
		}
		if a.Is4() {
			has4 = true
		} else {
			has6 = true
		}
	}
	check := func(gw netip.Addr, v6 bool, has bool) error {
		if !gw.IsValid() {
			return nil
		}
		if gw.Is6() != v6 || gw.IsUnspecified() || gw.IsMulticast() || !has {
			return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("invalid gateway %s", gw))
		}
		if !v6 {
			for _, p := range r.Addrs {
				if p.Addr().Is4() && p.Masked().Contains(gw) {
					return nil
				}
			}
			return contracts.Errf(contracts.ErrInvalid, fmt.Sprintf("gateway %s is not on any configured IPv4 subnet", gw))
		}
		return nil
	}
	if err := check(r.Gateway, false, has4); err != nil {
		return err
	}
	return check(r.Gateway6, true, has6)
}

// applyStatic sets addresses and default routes (no guard).
func (m *Manager) applyStatic(dev string, r StaticRequest) error {
	m.stopDHCPLocked(dev)
	l, err := m.nl.LinkByName(dev)
	if err != nil {
		return err
	}
	for _, a := range l.Addrs {
		if a.Addr().IsLinkLocalUnicast() || slices.Contains(r.Addrs, a) {
			continue
		}
		if err := m.nl.AddrDel(dev, a); err != nil {
			return err
		}
	}
	for _, a := range r.Addrs {
		if !slices.Contains(l.Addrs, a) {
			if err := m.nl.AddrAdd(dev, a); err != nil {
				return err
			}
		}
	}
	routes, err := m.nl.Routes()
	if err != nil {
		return err
	}
	for _, rt := range routes {
		if rt.Link == dev && rt.Dst.Bits() == 0 {
			if err := m.nl.RouteDel(rt); err != nil {
				return err
			}
		}
	}
	if r.Gateway.IsValid() {
		if err := m.nl.RouteReplace(m.defaultRoute(dev, defaultV4, r.Gateway)); err != nil {
			return err
		}
	}
	if r.Gateway6.IsValid() {
		if err := m.nl.RouteReplace(m.defaultRoute(dev, defaultV6, r.Gateway6)); err != nil {
			return err
		}
	}
	return nil
}

// NonManagementMetricBase is added to the interface index to form the
// metric of default routes csd installs on non-management interfaces.
const NonManagementMetricBase = 1000

// defaultRoute builds the default route csd installs on dev. The kernel's
// route replace keys on (table, dst, tos, priority) and ignores the output
// interface, so a metric-0 default on a service interface would silently
// replace the management default route and cut the operator off. Default
// routes on non-management interfaces therefore get a distinct, low-priority
// metric (NonManagementMetricBase + ifindex); only management interfaces
// (changes to which go through the guard) use metric 0.
func (m *Manager) defaultRoute(dev string, dst netip.Prefix, gw netip.Addr) sys.Route {
	r := sys.Route{Link: dev, Dst: dst, Gateway: gw}
	if m.mgmt.IsManagement(dev) {
		return r
	}
	idx := 0
	if l, err := m.nl.LinkByName(dev); err == nil {
		idx = l.Index
	}
	r.Metric = NonManagementMetricBase + idx
	return r
}

// IfaceSpec is the persisted configuration of an interface.
type IfaceSpec struct {
	Name     string         `json:"name"`
	Mode     string         `json:"mode"` // static | dhcp
	Addrs    []netip.Prefix `json:"addrs,omitempty"`
	Gateway  netip.Addr     `json:"gateway,omitzero"`
	Gateway6 netip.Addr     `json:"gateway6,omitzero"`
	Takeover bool           `json:"takeover,omitempty"`
}

// VLANSpec is the persisted definition of a VLAN interface.
type VLANSpec struct {
	Parent string `json:"parent"`
	ID     int    `json:"id"`
	Name   string `json:"name,omitempty"`
	// Persistent records the VLAN for restore after restart.
	Persistent bool `json:"persistent,omitempty"`
}

func persistOpFor(kind, id string, persistent bool, cfg any) *persistOp {
	if !persistent {
		return nil
	}
	raw, _ := json.Marshal(cfg)
	return &persistOp{Kind: kind, ID: id, Config: raw}
}

func (m *Manager) applyPersist(op *persistOp) error {
	if op == nil || m.store == nil {
		return nil
	}
	if op.Delete {
		return m.store.Delete(op.Kind, op.ID)
	}
	return m.store.Put(op.Kind, op.ID, true, op.Config)
}

// SetStatic configures static addressing.
func (m *Manager) SetStatic(ctx context.Context, dev string, r StaticRequest) (ChangeResult, error) {
	if err := validateStatic(r); err != nil {
		return ChangeResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	l, err := m.link(dev)
	if err != nil {
		return ChangeResult{}, err
	}
	if !m.dhcpRunning(dev) {
		if err := m.checkOwner(ctx, l, r.Takeover); err != nil {
			return ChangeResult{}, err
		}
	}
	spec := IfaceSpec{Name: dev, Mode: "static", Addrs: r.Addrs, Gateway: r.Gateway, Gateway6: r.Gateway6, Takeover: r.Takeover}
	return m.change(ctx, dev, r.Options, m.affectsManagement(dev, r.Addrs), "set static addressing on "+dev,
		func() error { return m.applyStatic(dev, r) }, persistOpFor(PersistKindIface, dev, r.Persistent, spec))
}

// EnableDHCP starts the csd DHCP client on dev.
func (m *Manager) EnableDHCP(ctx context.Context, dev string, o Options) (ChangeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, err := m.link(dev)
	if err != nil {
		return ChangeResult{}, err
	}
	if l.Loopback {
		return ChangeResult{}, contracts.Errf(contracts.ErrInvalid, "DHCP on loopback is not supported")
	}
	if m.dhcpRunning(dev) {
		return m.result(ctx, dev, nil), nil
	}
	if err := m.checkOwner(ctx, l, o.Takeover); err != nil {
		return ChangeResult{}, err
	}
	spec := IfaceSpec{Name: dev, Mode: "dhcp", Takeover: o.Takeover}
	return m.change(ctx, dev, o, m.affectsManagement(dev, nil), "enable DHCP client on "+dev,
		func() error {
			if !l.AdminUp {
				if err := m.nl.SetLinkUp(dev, true); err != nil {
					return err
				}
			}
			m.startDHCPLocked(dev)
			return nil
		}, persistOpFor(PersistKindIface, dev, o.Persistent, spec))
}

// DisableDHCP stops the csd DHCP client on dev and removes its lease.
func (m *Manager) DisableDHCP(ctx context.Context, dev string, o Options) (ChangeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := m.link(dev); err != nil {
		return ChangeResult{}, err
	}
	if !m.dhcpRunning(dev) {
		return ChangeResult{}, contracts.Errf(contracts.ErrConflict, "DHCP client is not running on "+dev)
	}
	var po *persistOp
	if m.store != nil {
		if sp, ok := m.store.Get(PersistKindIface, dev); ok && sp.Persistent {
			po = &persistOp{Kind: PersistKindIface, ID: dev, Delete: true}
		}
	}
	return m.change(ctx, dev, o, m.affectsManagement(dev, nil), "disable DHCP client on "+dev,
		func() error { m.stopDHCPLocked(dev); return nil }, po)
}

// SetLink brings dev administratively up or down.
func (m *Manager) SetLink(ctx context.Context, dev string, up bool, o Options) (ChangeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, err := m.link(dev)
	if err != nil {
		return ChangeResult{}, err
	}
	if l.Loopback && !up {
		return ChangeResult{}, contracts.Errf(contracts.ErrInvalid, "refusing to bring loopback down")
	}
	state := "down"
	if up {
		state = "up"
	}
	return m.change(ctx, dev, o, m.affectsManagement(dev, nil), "set link "+dev+" "+state,
		func() error { return m.nl.SetLinkUp(dev, up) }, nil)
}

// VLANName returns the default name of VLAN id on parent ("eth0.10").
func VLANName(parent string, id int) string { return parent + "." + strconv.Itoa(id) }

func (m *Manager) createVLAN(s VLANSpec) (string, error) {
	if err := validName(s.Parent); err != nil {
		return "", err
	}
	if s.ID < 1 || s.ID > 4094 {
		return "", contracts.Errf(contracts.ErrInvalid, "VLAN id must be 1..4094")
	}
	name := s.Name
	if name == "" {
		name = VLANName(s.Parent, s.ID)
	}
	if err := validName(name); err != nil {
		return "", err
	}
	p, err := m.link(s.Parent)
	if err != nil {
		return "", err
	}
	if p.Loopback || p.Type == "vlan" {
		return "", contracts.Errf(contracts.ErrInvalid, "VLAN parent must be a physical interface")
	}
	if _, err := m.nl.LinkByName(name); err == nil {
		return "", contracts.Errf(contracts.ErrConflict, "interface "+name+" already exists")
	}
	if err := m.nl.AddVLAN(s.Parent, s.ID, name); err != nil {
		return "", contracts.Errf(contracts.ErrUnavailable, "create VLAN: "+err.Error())
	}
	if err := m.nl.SetLinkUp(name, true); err != nil {
		_ = m.nl.DelLink(name)
		return "", contracts.Errf(contracts.ErrUnavailable, "bring VLAN up: "+err.Error())
	}
	return name, nil
}

// CreateVLAN creates (and brings up) a VLAN interface. A new interface
// cannot affect management, so no transaction is needed.
func (m *Manager) CreateVLAN(ctx context.Context, s VLANSpec) (Interface, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	name, err := m.createVLAN(s)
	if err != nil {
		return Interface{}, err
	}
	s.Name = name
	if s.Persistent && m.store != nil {
		if err := m.store.Put(PersistKindVLAN, name, true, s); err != nil {
			m.log.Warn("persist VLAN failed", "vlan", name, "err", err)
		}
	}
	l, err := m.nl.LinkByName(name)
	if err != nil {
		return Interface{}, contracts.Errf(contracts.ErrUnavailable, err.Error())
	}
	return m.describe(ctx, l), nil
}

// DeleteVLAN deletes a VLAN interface (guarded when it is management).
func (m *Manager) DeleteVLAN(ctx context.Context, name string, o Options) (ChangeResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, err := m.link(name)
	if err != nil {
		return ChangeResult{}, err
	}
	if l.Type != "vlan" {
		return ChangeResult{}, contracts.Errf(contracts.ErrInvalid, name+" is not a VLAN interface")
	}
	var po *persistOp
	if m.store != nil {
		if _, ok := m.store.Get(PersistKindVLAN, name); ok {
			po = &persistOp{Kind: PersistKindVLAN, ID: name, Delete: true}
		}
	}
	res, err := m.change(ctx, name, o, m.affectsManagement(name, nil), "delete VLAN "+name,
		func() error { m.stopDHCPLocked(name); return m.nl.DelLink(name) }, po)
	if err == nil {
		res.Interface = nil
	}
	return res, err
}

// Restorers returns the persist restorers of this package: "vlan" must be
// ordered before "iface".
func (m *Manager) Restorers() map[string]persist.Restorer {
	return map[string]persist.Restorer{
		PersistKindVLAN:  persist.RestorerFuncs{RestoreFn: m.restoreVLAN},
		PersistKindIface: persist.RestorerFuncs{RestoreFn: m.restoreIface},
	}
}

func (m *Manager) restoreVLAN(_ context.Context, sp persist.Spec) error {
	var s VLANSpec
	if err := json.Unmarshal(sp.Config, &s); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	name := s.Name
	if name == "" {
		name = VLANName(s.Parent, s.ID)
	}
	if _, err := m.nl.LinkByName(name); err == nil {
		return nil // already there
	}
	_, err := m.createVLAN(s)
	return err
}

// restoreIface re-applies a persisted (previously confirmed) configuration
// at start, without a transaction.
func (m *Manager) restoreIface(ctx context.Context, sp persist.Spec) error {
	var s IfaceSpec
	if err := json.Unmarshal(sp.Config, &s); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	l, err := m.link(s.Name)
	if err != nil {
		return err
	}
	if err := m.checkOwner(ctx, l, s.Takeover); err != nil {
		return err
	}
	switch s.Mode {
	case "static":
		r := StaticRequest{Addrs: s.Addrs, Gateway: s.Gateway, Gateway6: s.Gateway6}
		if err := validateStatic(r); err != nil {
			return err
		}
		return m.applyStatic(s.Name, r)
	case "dhcp":
		if !l.AdminUp {
			if err := m.nl.SetLinkUp(s.Name, true); err != nil {
				return err
			}
		}
		m.startDHCPLocked(s.Name)
		return nil
	}
	return fmt.Errorf("unknown interface mode %q", s.Mode)
}

// Close stops all DHCP clients (leases are released). A pending transaction
// stays persisted and is reverted by RecoverPending on the next start.
func (m *Manager) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.txTimer != nil {
		m.txTimer.Stop()
	}
	m.dmu.Lock()
	devs := make([]string, 0, len(m.dhcp))
	for d := range m.dhcp {
		devs = append(devs, d)
	}
	m.dmu.Unlock()
	for _, d := range devs {
		m.stopDHCPLocked(d)
	}
}

// ResolveManagement derives the management interfaces from the current
// links and routes and the addresses csd-app listens on: every interface
// holding a listen address, plus the interface(s) of the default route(s).
// A wildcard listen address marks every non-loopback interface with an
// address. Loopback listen addresses are ignored.
func ResolveManagement(links []sys.Link, routes []sys.Route, listen []netip.Addr) []string {
	set := map[string]bool{}
	for _, la := range listen {
		if la.IsLoopback() {
			continue
		}
		for _, l := range links {
			if l.Loopback {
				continue
			}
			for _, p := range l.Addrs {
				if la.IsUnspecified() || p.Addr() == la.Unmap() {
					set[l.Name] = true
				}
			}
		}
	}
	for _, r := range routes {
		if r.Dst.IsValid() && r.Dst.Bits() == 0 && r.Link != "" {
			set[r.Link] = true
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

func (m *Manager) pendingPath() string { return path.Join(m.stateDir, "iface-pending.json") }
