package iface

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
)

// Lease is an acquired DHCPv4 lease.
type Lease struct {
	Addr       netip.Prefix  `json:"addr"`
	Router     netip.Addr    `json:"router,omitzero"`
	DNS        []netip.Addr  `json:"dns,omitempty"`
	Server     netip.Addr    `json:"server,omitzero"`
	Duration   time.Duration `json:"duration"`    // lease time
	RenewAfter time.Duration `json:"renew_after"` // T1
	Acquired   time.Time     `json:"acquired"`
	// raw is the implementation's lease handle (e.g. *nclient4.Lease).
	raw any
}

// Expiry is when the lease runs out.
func (l Lease) Expiry() time.Time { return l.Acquired.Add(l.Duration) }

// DHCPClient obtains DHCPv4 leases for an interface. The Linux
// implementation uses github.com/insomniacslk/dhcp nclient4 (pure Go, raw
// packet socket); tests use a fake.
type DHCPClient interface {
	Acquire(ctx context.Context, iface string) (Lease, error)
	Renew(ctx context.Context, iface string, l Lease) (Lease, error)
	Release(iface string, l Lease) error
}

// DHCPStatus is the state of the csd DHCP client on an interface.
type DHCPStatus struct {
	Running   bool      `json:"running"`
	Lease     *Lease    `json:"lease,omitempty"`
	LastError string    `json:"last_error,omitempty"`
	Attempts  int       `json:"attempts"`
	Since     time.Time `json:"since"`
}

const (
	defaultLease       = time.Hour
	dhcpRetryMin       = 2 * time.Second
	dhcpRetryMax       = time.Minute
	minRenewAfter      = 10 * time.Second
	renewRetryInterval = 30 * time.Second
)

// leaseFromACK converts a DHCPACK into a Lease (pure function).
func leaseFromACK(ack *dhcpv4.DHCPv4, acquired time.Time) (Lease, error) {
	if ack == nil {
		return Lease{}, errors.New("dhcp: empty ack")
	}
	ip, ok := netip.AddrFromSlice(ack.YourIPAddr.To4())
	if !ok || ip.IsUnspecified() {
		return Lease{}, errors.New("dhcp: ack without address")
	}
	mask := ack.SubnetMask()
	bits := 24
	if mask != nil {
		if ones, size := mask.Size(); size == 32 {
			bits = ones
		}
	}
	l := Lease{Addr: netip.PrefixFrom(ip, bits), Acquired: acquired}
	if rs := ack.Router(); len(rs) > 0 {
		if a, ok := netip.AddrFromSlice(rs[0].To4()); ok {
			l.Router = a
		}
	}
	for _, d := range ack.DNS() {
		if a, ok := netip.AddrFromSlice(d.To4()); ok {
			l.DNS = append(l.DNS, a)
		}
	}
	if s := ack.ServerIdentifier(); s != nil {
		if a, ok := netip.AddrFromSlice(s.To4()); ok {
			l.Server = a
		}
	}
	l.Duration = ack.IPAddressLeaseTime(defaultLease)
	if l.Duration <= 0 {
		l.Duration = defaultLease
	}
	l.RenewAfter = ack.IPAddressRenewalTime(l.Duration / 2)
	if l.RenewAfter <= 0 || l.RenewAfter >= l.Duration {
		l.RenewAfter = l.Duration / 2
	}
	if l.RenewAfter < minRenewAfter {
		l.RenewAfter = minRenewAfter
	}
	return l, nil
}

var defaultV4 = netip.MustParsePrefix("0.0.0.0/0")
var defaultV6 = netip.MustParsePrefix("::/0")

type dhcpRun struct {
	cancel context.CancelFunc
	done   chan struct{}
	status DHCPStatus
	lease  *Lease
}

// applyLease installs l on dev, replacing old (if any).
func (m *Manager) applyLease(dev string, old *Lease, l Lease) error {
	if old != nil && old.Addr != l.Addr {
		_ = m.nl.AddrDel(dev, old.Addr)
	}
	if err := m.nl.AddrAdd(dev, l.Addr); err != nil {
		return err
	}
	if l.Router.IsValid() {
		if err := m.nl.RouteReplace(sys.Route{Link: dev, Dst: defaultV4, Gateway: l.Router}); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) removeLease(dev string, l *Lease) {
	if l == nil {
		return
	}
	_ = m.nl.AddrDel(dev, l.Addr)
	if l.Router.IsValid() {
		_ = m.nl.RouteDel(sys.Route{Link: dev, Dst: defaultV4, Gateway: l.Router})
	}
}

func (m *Manager) setDHCP(dev string, f func(r *dhcpRun)) {
	m.dmu.Lock()
	defer m.dmu.Unlock()
	if r := m.dhcp[dev]; r != nil {
		f(r)
	}
}

// startDHCPLocked launches the client loop for dev. Caller holds m.mu.
func (m *Manager) startDHCPLocked(dev string) {
	m.dmu.Lock()
	if _, ok := m.dhcp[dev]; ok {
		m.dmu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &dhcpRun{cancel: cancel, done: make(chan struct{}), status: DHCPStatus{Running: true, Since: m.clock.Now()}}
	m.dhcp[dev] = r
	m.dmu.Unlock()
	go m.dhcpLoop(ctx, dev, r)
}

// stopDHCPLocked stops the client for dev, releases and removes the lease.
func (m *Manager) stopDHCPLocked(dev string) {
	m.dmu.Lock()
	r := m.dhcp[dev]
	delete(m.dhcp, dev)
	m.dmu.Unlock()
	if r == nil {
		return
	}
	r.cancel()
	<-r.done
	if r.lease != nil {
		if m.dhcpc != nil {
			_ = m.dhcpc.Release(dev, *r.lease)
		}
		m.removeLease(dev, r.lease)
	}
}

func (m *Manager) dhcpRunning(dev string) bool {
	m.dmu.Lock()
	defer m.dmu.Unlock()
	_, ok := m.dhcp[dev]
	return ok
}

func (m *Manager) dhcpStatus(dev string) *DHCPStatus {
	m.dmu.Lock()
	defer m.dmu.Unlock()
	r := m.dhcp[dev]
	if r == nil {
		return nil
	}
	st := r.status
	if st.Lease != nil {
		l := *st.Lease
		st.Lease = &l
	}
	return &st
}

func (m *Manager) dhcpLoop(ctx context.Context, dev string, r *dhcpRun) {
	defer close(r.done)
	if m.dhcpc == nil {
		m.setDHCP(dev, func(r *dhcpRun) { r.status.LastError = "no DHCP client available on this platform" })
		<-ctx.Done()
		return
	}
	backoff := dhcpRetryMin
	wait := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-m.clock.After(d):
			return true
		}
	}
	for {
		m.dmu.Lock()
		r.status.Attempts++
		m.dmu.Unlock()
		l, err := m.dhcpc.Acquire(ctx, dev)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = m.applyLease(dev, nil, l)
		}
		if err != nil {
			m.setDHCP(dev, func(r *dhcpRun) { r.status.LastError = err.Error() })
			m.log.Warn("dhcp acquire failed", "iface", dev, "err", err, "retry", backoff)
			if !wait(backoff) {
				return
			}
			backoff = min(backoff*2, dhcpRetryMax)
			continue
		}
		backoff = dhcpRetryMin
		m.dmu.Lock()
		lc := l
		r.lease, r.status.Lease, r.status.LastError = &lc, &lc, ""
		m.dmu.Unlock()
		next := l.RenewAfter
		for {
			if !wait(next) {
				return
			}
			nl, err := m.dhcpc.Renew(ctx, dev, l)
			if ctx.Err() != nil {
				return
			}
			if err == nil {
				err = m.applyLease(dev, &l, nl)
			}
			if err != nil {
				m.setDHCP(dev, func(r *dhcpRun) { r.status.LastError = "renew: " + err.Error() })
				remaining := l.Expiry().Sub(m.clock.Now())
				if remaining <= 0 {
					m.removeLease(dev, &l)
					m.dmu.Lock()
					r.lease, r.status.Lease = nil, nil
					m.dmu.Unlock()
					break // re-acquire
				}
				next = min(renewRetryInterval, remaining)
				continue
			}
			l = nl
			lc := l
			m.dmu.Lock()
			r.lease, r.status.Lease, r.status.LastError = &lc, &lc, ""
			m.dmu.Unlock()
			next = l.RenewAfter
		}
	}
}
