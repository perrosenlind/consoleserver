package iface

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// TxState is the state of a management transaction.
type TxState string

const (
	TxPending   TxState = "pending"
	TxConfirmed TxState = "confirmed"
	TxReverted  TxState = "reverted"
)

// Snapshot is the restorable state of one interface.
type Snapshot struct {
	Link    string         `json:"link"`
	Exists  bool           `json:"exists"`
	AdminUp bool           `json:"admin_up"`
	Addrs   []netip.Prefix `json:"addrs,omitempty"`
	Routes  []sys.Route    `json:"routes,omitempty"` // default routes on Link
	DHCP    bool           `json:"dhcp"`             // csd DHCP client was running
	Parent  string         `json:"parent,omitempty"` // for VLAN re-creation
	VLANID  int            `json:"vlan_id,omitempty"`
}

// persistOp is the store mutation applied when a change is committed.
type persistOp struct {
	Kind   string          `json:"kind"`
	ID     string          `json:"id"`
	Config json.RawMessage `json:"config,omitempty"`
	Delete bool            `json:"delete,omitempty"`
}

// Transaction is a management change awaiting confirmation. Only one may be
// pending at a time.
type Transaction struct {
	ID          string     `json:"id"`
	Link        string     `json:"link"`
	Description string     `json:"description"`
	State       TxState    `json:"state"`
	CreatedAt   time.Time  `json:"created_at"`
	Deadline    time.Time  `json:"deadline"`
	Before      Snapshot   `json:"before"`
	Persist     *persistOp `json:"persist,omitempty"`
	RevertError string     `json:"revert_error,omitempty"`
}

func newTxID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "tx-" + hex.EncodeToString(b[:])
}

// ManagementGuard is implemented by Manager: management changes become
// transactions with persisted pending state and auto-revert.
type ManagementGuard interface {
	Pending() *Transaction
	Confirm(id string) (Transaction, error)
	Revert(id string) (Transaction, error)
	RecoverPending(ctx context.Context) (*Transaction, error)
}

var _ ManagementGuard = (*Manager)(nil)

func (m *Manager) snapshot(dev string) (Snapshot, error) {
	s := Snapshot{Link: dev, DHCP: m.dhcpRunning(dev)}
	l, err := m.nl.LinkByName(dev)
	if err != nil {
		if sys.IsNotExist(err) {
			return s, nil
		}
		return s, err
	}
	s.Exists, s.AdminUp, s.Addrs, s.Parent, s.VLANID = true, l.AdminUp, slices.Clone(l.Addrs), l.Parent, l.VLANID
	routes, err := m.nl.Routes()
	if err != nil {
		return s, err
	}
	for _, r := range routes {
		if r.Link == dev && r.Dst.Bits() == 0 {
			s.Routes = append(s.Routes, r)
		}
	}
	return s, nil
}

// restore puts dev back into snapshot state. Caller holds m.mu.
func (m *Manager) restore(s Snapshot) error {
	var errs []error
	cur, err := m.nl.LinkByName(s.Link)
	exists := err == nil
	switch {
	case !s.Exists && exists:
		m.stopDHCPLocked(s.Link)
		return m.nl.DelLink(s.Link)
	case !s.Exists:
		return nil
	case !exists && s.VLANID > 0:
		if err := m.nl.AddVLAN(s.Parent, s.VLANID, s.Link); err != nil {
			return fmt.Errorf("recreate VLAN %s: %w", s.Link, err)
		}
		cur = sys.Link{Name: s.Link}
	case !exists:
		return fmt.Errorf("interface %s vanished: %w", s.Link, err)
	}
	if !s.DHCP {
		m.stopDHCPLocked(s.Link)
	}
	for _, a := range cur.Addrs {
		if a.Addr().IsLinkLocalUnicast() || slices.Contains(s.Addrs, a) {
			continue
		}
		if err := m.nl.AddrDel(s.Link, a); err != nil {
			errs = append(errs, err)
		}
	}
	for _, a := range s.Addrs {
		if !slices.Contains(cur.Addrs, a) {
			if err := m.nl.AddrAdd(s.Link, a); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if routes, err := m.nl.Routes(); err == nil {
		for _, r := range routes {
			if r.Link == s.Link && r.Dst.Bits() == 0 && !slices.Contains(s.Routes, r) {
				if err := m.nl.RouteDel(r); err != nil {
					errs = append(errs, err)
				}
			}
		}
	} else {
		errs = append(errs, err)
	}
	if err := m.nl.SetLinkUp(s.Link, s.AdminUp); err != nil {
		errs = append(errs, err)
	}
	for _, r := range s.Routes {
		if err := m.nl.RouteReplace(r); err != nil {
			errs = append(errs, err)
		}
	}
	if s.DHCP {
		m.startDHCPLocked(s.Link)
	}
	return errors.Join(errs...)
}

// change applies fn directly, or – when the change affects management – as
// a guarded transaction. Caller holds m.mu.
func (m *Manager) change(ctx context.Context, dev string, o Options, affects bool, desc string, fn func() error, po *persistOp) (ChangeResult, error) {
	window, err := m.revertWindow(o)
	if err != nil {
		return ChangeResult{}, err
	}
	if !affects {
		if err := fn(); err != nil {
			return ChangeResult{}, contracts.Errf(contracts.ErrUnavailable, desc+": "+err.Error())
		}
		if err := m.applyPersist(po); err != nil {
			m.log.Warn("persist interface config failed", "iface", dev, "err", err)
		}
		return m.result(ctx, dev, nil), nil
	}
	if m.tx != nil {
		e := contracts.Errf(contracts.ErrConflict, "management transaction "+m.tx.ID+" is pending; confirm or revert it first")
		e.Details = map[string]any{"transaction_id": m.tx.ID}
		return ChangeResult{}, e
	}
	snap, err := m.snapshot(dev)
	if err != nil {
		return ChangeResult{}, contracts.Errf(contracts.ErrUnavailable, "snapshot "+dev+": "+err.Error())
	}
	now := m.clock.Now()
	tx := &Transaction{ID: newTxID(), Link: dev, Description: desc, State: TxPending, CreatedAt: now, Deadline: now.Add(window), Before: snap, Persist: po}
	// Persist before touching anything: a crash from here on reverts on start.
	if err := sys.SaveJSON(m.fs, m.pendingPath(), tx, 0o600); err != nil {
		return ChangeResult{}, contracts.Errf(contracts.ErrUnavailable, "persist pending transaction: "+err.Error())
	}
	if err := fn(); err != nil {
		rerr := m.restore(snap)
		_ = m.fs.Remove(m.pendingPath())
		msg := desc + ": " + err.Error()
		if rerr != nil {
			msg += " (rollback: " + rerr.Error() + ")"
		}
		return ChangeResult{}, contracts.Errf(contracts.ErrUnavailable, msg)
	}
	m.tx = tx
	id := tx.ID
	m.txTimer = m.clock.AfterFunc(window, func() { m.autoRevert(id) })
	m.log.Warn("management change applied; confirm before deadline or it reverts", "tx", id, "iface", dev, "deadline", tx.Deadline)
	return m.result(ctx, dev, tx), nil
}

func (m *Manager) autoRevert(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tx == nil || m.tx.ID != id {
		return
	}
	m.log.Warn("management change not confirmed; reverting", "tx", id, "iface", m.tx.Link)
	m.revertLocked()
}

func (m *Manager) revertLocked() Transaction {
	tx := m.tx
	if err := m.restore(tx.Before); err != nil {
		tx.RevertError = err.Error()
		m.log.Error("revert of management change incomplete", "tx", tx.ID, "err", err)
	}
	if err := m.fs.Remove(m.pendingPath()); err != nil {
		m.log.Error("remove pending transaction file", "err", err)
	}
	tx.State = TxReverted
	m.tx, m.txTimer = nil, nil
	return *tx
}

func (m *Manager) pendingTx(id string) error {
	if m.tx == nil || m.tx.ID != id {
		return contracts.Errf(contracts.ErrNotFound, "no pending transaction "+id)
	}
	return nil
}

// Pending returns the pending transaction, if any.
func (m *Manager) Pending() *Transaction {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tx == nil {
		return nil
	}
	c := *m.tx
	return &c
}

// Confirm commits a pending transaction.
func (m *Manager) Confirm(id string) (Transaction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.pendingTx(id); err != nil {
		return Transaction{}, err
	}
	if m.txTimer != nil {
		m.txTimer.Stop()
	}
	tx := m.tx
	if err := m.applyPersist(tx.Persist); err != nil {
		m.log.Warn("persist interface config failed", "iface", tx.Link, "err", err)
	}
	if err := m.fs.Remove(m.pendingPath()); err != nil {
		return Transaction{}, contracts.Errf(contracts.ErrUnavailable, "remove pending transaction: "+err.Error())
	}
	tx.State = TxConfirmed
	m.tx, m.txTimer = nil, nil
	return *tx, nil
}

// Revert rolls back a pending transaction immediately.
func (m *Manager) Revert(id string) (Transaction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.pendingTx(id); err != nil {
		return Transaction{}, err
	}
	if m.txTimer != nil {
		m.txTimer.Stop()
	}
	return m.revertLocked(), nil
}

// RecoverPending must be called once at agent start, before any other
// change: a transaction persisted by a previous run that was neither
// confirmed nor reverted (crash, power loss) is reverted now.
func (m *Manager) RecoverPending(_ context.Context) (*Transaction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var tx Transaction
	found, err := sys.LoadJSON(m.fs, m.pendingPath(), &tx)
	if err != nil {
		// Corrupt file: nothing we can safely revert to; drop it loudly.
		m.log.Error("unreadable pending transaction; discarding", "err", err)
		_ = m.fs.Remove(m.pendingPath())
		return nil, err
	}
	if !found {
		return nil, nil
	}
	m.tx = &tx
	out := m.revertLocked()
	m.log.Warn("reverted unconfirmed management change from previous run", "tx", out.ID, "iface", out.Link)
	return &out, nil
}
