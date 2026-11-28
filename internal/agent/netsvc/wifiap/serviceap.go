package wifiap

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sort"
	"sync"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/dnsmasq"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/nat"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ServiceAPKind is the persist.Spec kind of service APs.
const ServiceAPKind = "serviceap"

// ServiceAPSpec is the one-shot "service AP": access point + gateway
// address + DHCP/DNS + optional NAT toward Upstream.
type ServiceAPSpec struct {
	ID string `json:"id"`
	// AP describes the radio side; AP.ID and AP.Persistent are managed.
	AP Spec `json:"ap"`
	// Address is the AP-side gateway address, e.g. 192.0.2.1/24.
	Address    netip.Prefix       `json:"address"`
	RangeStart netip.Addr         `json:"range_start,omitzero"`
	RangeEnd   netip.Addr         `json:"range_end,omitzero"`
	LeaseTime  contracts.Duration `json:"lease_time,omitempty"`
	// DNS: local records and upstream resolvers served to AP clients.
	Records   []dnsmasq.Record `json:"records,omitempty"`
	Upstreams []string         `json:"dns_upstreams,omitempty"`
	// Upstream, when set, masquerades AP clients toward this interface.
	Upstream   string `json:"upstream,omitempty"`
	Persistent bool   `json:"persistent"`
}

// SubID is the id used for the AP, dnsmasq instance and NAT rule.
func (s ServiceAPSpec) SubID() string { return "sap-" + s.ID }

func (s *ServiceAPSpec) normalize() error {
	if !sys.ValidID(s.ID) || len(s.ID) > 60 {
		return invalid("invalid id %q", s.ID)
	}
	s.AP.ID = s.SubID()
	s.AP.Persistent = false
	if err := s.AP.Validate(); err != nil {
		return err
	}
	a := s.Address
	if !a.IsValid() || !a.Addr().Is4() || a.Bits() < 8 || a.Bits() > 30 {
		return invalid("address must be an IPv4 address with prefix /8../30, e.g. 192.0.2.1/24")
	}
	if a.Addr() == a.Masked().Addr() {
		return invalid("address %s is the network address", a)
	}
	if s.Upstream != "" {
		if !sys.ValidIfaceName(s.Upstream) || s.Upstream == "lo" {
			return invalid("invalid upstream interface %q", s.Upstream)
		}
		if s.Upstream == s.AP.Interface {
			return invalid("upstream must differ from the AP interface")
		}
	}
	return nil
}

func (s ServiceAPSpec) dnsmasqSpec() dnsmasq.Spec {
	return dnsmasq.Spec{
		ID:        s.SubID(),
		Interface: s.AP.Interface,
		DHCP: dnsmasq.DHCP{
			Enabled:    true,
			Subnet:     s.Address.Masked(),
			RangeStart: s.RangeStart,
			RangeEnd:   s.RangeEnd,
			Gateway:    s.Address.Addr(),
			DNSServers: []netip.Addr{s.Address.Addr()},
			LeaseTime:  s.LeaseTime,
		},
		DNS: dnsmasq.DNS{Enabled: true, Records: s.Records, Upstreams: s.Upstreams},
	}
}

func (s ServiceAPSpec) natRule() nat.Rule {
	return nat.Rule{ID: s.SubID(), FromInterface: s.AP.Interface, FromSubnet: s.Address.Masked(), To: s.Upstream, Masquerade: true}
}

// ServiceAPStatus is the runtime view of a service AP.
type ServiceAPStatus struct {
	Spec         ServiceAPSpec   `json:"spec"`
	State        string          `json:"state"` // running, needs_secret
	AddressAdded bool            `json:"address_added"`
	AP           *Status         `json:"ap,omitempty"`
	DNSMasq      *dnsmasq.Status `json:"dnsmasq,omitempty"`
	NAT          *nat.Rule       `json:"nat,omitempty"`
}

// storedServiceAP is what goes into the persist store (no passphrase).
type storedServiceAP struct {
	Spec         ServiceAPSpec `json:"spec"`
	AddressAdded bool          `json:"address_added"`
}

// ServiceAPConfig wires the component managers. AP, DNSMasq and Netlink are
// required; NAT is required only for specs with an Upstream.
type ServiceAPConfig struct {
	AP           *Manager
	DNSMasq      *dnsmasq.Manager
	NAT          *nat.Manager
	Netlink      sys.Netlink
	Store        *persist.Store
	SecretSource SecretSource
	Log          *slog.Logger
	MaxServiceAP int // default 2
}

type serviceAP struct {
	spec         ServiceAPSpec
	addressAdded bool
	running      bool
	natActive    bool
}

// ServiceAPs manages service APs.
type ServiceAPs struct {
	cfg ServiceAPConfig

	mu   sync.Mutex
	saps map[string]*serviceAP
}

// NewServiceAPs returns a ServiceAPs manager.
func NewServiceAPs(cfg ServiceAPConfig) *ServiceAPs {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.MaxServiceAP <= 0 {
		cfg.MaxServiceAP = 2
	}
	return &ServiceAPs{cfg: cfg, saps: map[string]*serviceAP{}}
}

// Start brings up a service AP. On any failure everything done so far is
// undone in reverse order.
func (m *ServiceAPs) Start(ctx context.Context, s ServiceAPSpec, passphrase string) (ServiceAPStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sap, err := m.startLocked(ctx, s, passphrase)
	if err != nil {
		return ServiceAPStatus{}, err
	}
	if m.cfg.Store != nil {
		if err := m.cfg.Store.Put(ServiceAPKind, s.ID, sap.spec.Persistent, storedServiceAP{Spec: sap.spec, AddressAdded: sap.addressAdded}); err != nil {
			m.teardownLocked(ctx, sap)
			delete(m.saps, s.ID)
			return ServiceAPStatus{}, err
		}
	}
	return m.statusLocked(sap), nil
}

func (m *ServiceAPs) startLocked(ctx context.Context, s ServiceAPSpec, passphrase string) (*serviceAP, error) {
	if err := s.normalize(); err != nil {
		return nil, err
	}
	if err := ValidatePassphrase(passphrase); err != nil {
		return nil, err
	}
	if err := m.cfg.AP.checkMgmt(s.AP); err != nil {
		return nil, err
	}
	if s.Upstream != "" && m.cfg.NAT == nil {
		return nil, contracts.Errf(contracts.ErrUnavailable, "NAT is not available on this agent")
	}
	if old, ok := m.saps[s.ID]; ok {
		m.teardownLocked(ctx, old)
		delete(m.saps, s.ID)
	}
	if len(m.saps) >= m.cfg.MaxServiceAP {
		return nil, contracts.Errf(contracts.ErrResourceLimit, fmt.Sprintf("too many service APs (max %d)", m.cfg.MaxServiceAP))
	}
	sap := &serviceAP{spec: s}
	var undo []func()
	fail := func(err error) (*serviceAP, error) {
		for i := len(undo) - 1; i >= 0; i-- {
			undo[i]()
		}
		return nil, err
	}

	link, err := m.cfg.Netlink.LinkByName(s.AP.Interface)
	if err != nil {
		return fail(contracts.Errf(contracts.ErrNotFound, fmt.Sprintf("interface %s: %v", s.AP.Interface, err)))
	}
	if !slices.Contains(link.Addrs, s.Address) {
		if err := m.cfg.Netlink.AddrAdd(s.AP.Interface, s.Address); err != nil {
			return fail(fmt.Errorf("assign %s to %s: %w", s.Address, s.AP.Interface, err))
		}
		sap.addressAdded = true
		undo = append(undo, func() { _ = m.cfg.Netlink.AddrDel(s.AP.Interface, s.Address) })
	}
	if _, err := m.cfg.AP.StartInternal(ctx, s.AP, passphrase); err != nil {
		return fail(err)
	}
	undo = append(undo, func() { _ = m.cfg.AP.StopInternal(ctx, s.AP.ID) })
	if _, err := m.cfg.DNSMasq.StartInternal(ctx, s.dnsmasqSpec()); err != nil {
		return fail(err)
	}
	undo = append(undo, func() { _ = m.cfg.DNSMasq.StopInternal(ctx, s.SubID()) })
	if s.Upstream != "" {
		if _, err := m.cfg.NAT.AddInternal(ctx, s.natRule()); err != nil {
			return fail(err)
		}
		sap.natActive = true
	}
	sap.running = true
	m.saps[s.ID] = sap
	m.cfg.Log.Info("service AP started", "id", s.ID, "interface", s.AP.Interface, "address", s.Address, "upstream", s.Upstream)
	return sap, nil
}

func (m *ServiceAPs) teardownLocked(ctx context.Context, sap *serviceAP) {
	s := sap.spec
	if sap.natActive {
		if err := m.cfg.NAT.RemoveInternal(ctx, s.SubID()); err != nil {
			m.cfg.Log.Error("service AP: remove NAT failed", "id", s.ID, "err", err)
		}
	}
	if sap.running {
		_ = m.cfg.DNSMasq.StopInternal(ctx, s.SubID())
		_ = m.cfg.AP.StopInternal(ctx, s.AP.ID)
	}
	if sap.addressAdded && sap.running {
		_ = m.cfg.Netlink.AddrDel(s.AP.Interface, s.Address)
	}
	sap.running, sap.natActive = false, false
}

// Stop tears a service AP down and removes it from the store.
func (m *ServiceAPs) Stop(ctx context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	sap, ok := m.saps[id]
	if !ok {
		return contracts.Errf(contracts.ErrNotFound, "no service AP "+id)
	}
	m.teardownLocked(ctx, sap)
	delete(m.saps, id)
	m.cfg.Log.Info("service AP stopped", "id", id)
	if m.cfg.Store != nil {
		return m.cfg.Store.Delete(ServiceAPKind, id)
	}
	return nil
}

// ProvideSecret starts a restored service AP waiting in needs_secret.
func (m *ServiceAPs) ProvideSecret(ctx context.Context, id, passphrase string) (ServiceAPStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sap, ok := m.saps[id]
	if !ok {
		return ServiceAPStatus{}, contracts.Errf(contracts.ErrNotFound, "no service AP "+id)
	}
	if sap.running {
		return ServiceAPStatus{}, contracts.Errf(contracts.ErrConflict, "service AP "+id+" is already running")
	}
	delete(m.saps, id)
	started, err := m.startLocked(ctx, sap.spec, passphrase)
	if err != nil {
		m.saps[id] = sap
		return ServiceAPStatus{}, err
	}
	return m.statusLocked(started), nil
}

func (m *ServiceAPs) statusLocked(sap *serviceAP) ServiceAPStatus {
	st := ServiceAPStatus{Spec: sap.spec, AddressAdded: sap.addressAdded, State: StateNeedsSecret}
	if !sap.running {
		return st
	}
	st.State = "running"
	if a, err := m.cfg.AP.Get(sap.spec.AP.ID); err == nil {
		st.AP = &a
		st.State = a.State
	}
	if d, err := m.cfg.DNSMasq.Get(sap.spec.SubID()); err == nil {
		st.DNSMasq = &d
	}
	if sap.natActive {
		if r, err := m.cfg.NAT.Get(sap.spec.SubID()); err == nil {
			st.NAT = &r
		}
	}
	return st
}

// Get returns one service AP.
func (m *ServiceAPs) Get(id string) (ServiceAPStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sap, ok := m.saps[id]
	if !ok {
		return ServiceAPStatus{}, contracts.Errf(contracts.ErrNotFound, "no service AP "+id)
	}
	return m.statusLocked(sap), nil
}

// List returns all service APs sorted by id.
func (m *ServiceAPs) List() []ServiceAPStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]ServiceAPStatus, 0, len(m.saps))
	for _, sap := range m.saps {
		out = append(out, m.statusLocked(sap))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Spec.ID < out[j].Spec.ID })
	return out
}

// Close tears down every service AP (store untouched).
func (m *ServiceAPs) Close(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, sap := range m.saps {
		m.teardownLocked(ctx, sap)
		delete(m.saps, id)
	}
}

// Restorer returns the persist.Restorer for ServiceAPKind. A temporary
// service AP left over from a crash has its hostapd config wiped, its
// dnsmasq config removed and the gateway address it added deleted; stale
// NAT is removed by nat.Manager.Settle.
func (m *ServiceAPs) Restorer() persist.Restorer {
	return persist.RestorerFuncs{
		RestoreFn: func(ctx context.Context, sp persist.Spec) error {
			var st storedServiceAP
			if err := json.Unmarshal(sp.Config, &st); err != nil {
				return err
			}
			s := st.Spec
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.cfg.SecretSource != nil {
				pass, err := m.cfg.SecretSource(s.ID)
				if err == nil && pass != "" {
					_, err := m.startLocked(ctx, s, pass)
					return err
				}
				if err != nil {
					m.cfg.Log.Warn("no secret for persistent service AP", "id", s.ID, "err", err)
				}
			}
			if err := s.normalize(); err != nil {
				return err
			}
			m.saps[s.ID] = &serviceAP{spec: s}
			m.cfg.Log.Warn("persistent service AP waiting for passphrase", "id", s.ID)
			return nil
		},
		CleanupFn: func(ctx context.Context, sp persist.Spec) error {
			var st storedServiceAP
			if err := json.Unmarshal(sp.Config, &st); err != nil {
				return err
			}
			s := st.Spec
			if !sys.ValidID(s.ID) {
				return nil
			}
			_ = m.cfg.AP.Restorer().Cleanup(ctx, persist.Spec{ID: s.SubID(), Kind: Kind})
			_ = m.cfg.DNSMasq.Restorer().Cleanup(ctx, persist.Spec{ID: s.SubID(), Kind: dnsmasq.Kind})
			if st.AddressAdded && s.Address.IsValid() && sys.ValidIfaceName(s.AP.Interface) {
				_ = m.cfg.Netlink.AddrDel(s.AP.Interface, s.Address)
			}
			return nil
		},
	}
}
