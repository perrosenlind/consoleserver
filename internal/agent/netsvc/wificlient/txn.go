package wificlient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/iface"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Transaction is a Wi-Fi management change awaiting confirmation. It is the
// API view: it never contains keyfile snapshots or secrets.
type Transaction struct {
	ID          string        `json:"id"`
	Interface   string        `json:"interface"`
	Description string        `json:"description"`
	State       iface.TxState `json:"state"`
	CreatedAt   time.Time     `json:"created_at"`
	Deadline    time.Time     `json:"deadline"`
	// PreviousConnection is the UUID reactivated on revert ("" = none).
	PreviousConnection string   `json:"previous_connection,omitempty"`
	Profiles           []string `json:"profiles,omitempty"` // affected profile UUIDs
	RevertError        string   `json:"revert_error,omitempty"`
}

// snapshot is the pre-change state of one csd profile. Keyfile includes
// the PSK, so the pending file is 0600 and wiped on confirm/revert.
type snapshot struct {
	UUID    string `json:"uuid"`
	Keyfile string `json:"keyfile"`
}

// pendingTx is persisted at <state>/wificlient-pending.json (0600) before
// anything is changed, so a crash reverts at the next start.
type pendingTx struct {
	Tx        Transaction `json:"tx"`
	Snapshots []snapshot  `json:"snapshots,omitempty"`
}

func newTxID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "wtx-" + hex.EncodeToString(b[:])
}

// guardedLocked applies fn as a transaction on management device dev:
// persist pending state, apply, arm the auto-revert timer. If fn fails the
// change is reverted at once. Caller holds m.mu.
func (m *Manager) guardedLocked(ctx context.Context, dev string, after contracts.Duration, desc, prev string, snaps []snapshot, fn func() error, profileID string) (ChangeResult, error) {
	window, err := m.revertWindow(after)
	if err != nil {
		return ChangeResult{}, err
	}
	if m.tx != nil {
		e := contracts.Errf(contracts.ErrConflict, "Wi-Fi management transaction "+m.tx.Tx.ID+" is pending; confirm or revert it first")
		e.Details = map[string]any{"transaction_id": m.tx.Tx.ID}
		return ChangeResult{}, e
	}
	if m.cfg.IfacePending != nil {
		if id := m.cfg.IfacePending(); id != "" {
			e := contracts.Errf(contracts.ErrConflict, "interface management transaction "+id+" is pending; confirm or revert it first")
			e.Details = map[string]any{"transaction_id": id}
			return ChangeResult{}, e
		}
	}
	now := m.cfg.Clock.Now()
	pt := &pendingTx{Tx: Transaction{ID: newTxID(), Interface: dev, Description: desc, State: iface.TxPending,
		CreatedAt: now, Deadline: now.Add(window), PreviousConnection: prev}, Snapshots: snaps}
	for _, s := range snaps {
		pt.Tx.Profiles = append(pt.Tx.Profiles, s.UUID)
	}
	if profileID != "" && len(snaps) == 0 {
		pt.Tx.Profiles = []string{profileID}
	}
	if err := m.cfg.FS.MkdirAll(m.cfg.StateDir, 0o700); err != nil {
		return ChangeResult{}, unavailable("persist pending transaction: %v", err)
	}
	if err := sys.SaveJSON(m.cfg.FS, m.pendingPath(), pt, 0o600); err != nil {
		return ChangeResult{}, unavailable("persist pending transaction: %v", err)
	}
	if err := fn(); err != nil {
		rerr := m.restoreLocked(ctx, pt)
		_ = wipe(m.cfg.FS, m.pendingPath())
		msg := desc + ": " + err.Error()
		if rerr != nil {
			msg += " (rollback: " + rerr.Error() + ")"
		}
		return ChangeResult{}, contracts.Errf(contracts.ErrUnavailable, msg)
	}
	m.tx = pt
	id := pt.Tx.ID
	m.txTimer = m.cfg.Clock.AfterFunc(window, func() { m.autoRevert(id) })
	m.log.Warn("wifi management change applied; confirm before deadline or it reverts", "tx", id, "iface", dev, "deadline", pt.Tx.Deadline)
	t := pt.Tx
	res := ChangeResult{Applied: true, Pending: true, Transaction: &t}
	if profileID != "" {
		if p, err := m.profileLocked(ctx, profileID); err == nil {
			res.Profile = &p
		}
	}
	return res, nil
}

// restoreLocked puts the snapshotted profiles back and reactivates the
// previous connection.
func (m *Manager) restoreLocked(ctx context.Context, pt *pendingTx) error {
	var errs []error
	for _, s := range pt.Snapshots {
		p := m.keyfilePath(s.UUID)
		if err := m.cfg.FS.WriteFile(p, []byte(s.Keyfile), 0o600); err != nil {
			errs = append(errs, err)
			continue
		}
		if err := m.nm.load(ctx, p); err != nil {
			errs = append(errs, err)
		}
		m.addManagedLocked(s.UUID)
	}
	if len(pt.Snapshots) > 0 {
		if err := m.saveStateLocked(); err != nil {
			errs = append(errs, err)
		}
	}
	if prev := pt.Tx.PreviousConnection; prev != "" {
		if err := m.nm.up(ctx, prev, pt.Tx.Interface); err != nil {
			errs = append(errs, err)
		}
	} else {
		// Nothing was active before: deactivate what the change activated.
		// (`nmcli device disconnect` is deliberately not used: it blocks
		// autoconnect on the device, which would stop roaming.)
		for _, id := range pt.Tx.Profiles {
			if err := m.nm.down(ctx, id); err != nil && !isNotActive(err) {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}

// isNotActive reports an nmcli "not an active connection" failure, which is
// fine when reverting.
func isNotActive(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "not an active") || strings.Contains(err.Error(), "not active"))
}

func (m *Manager) autoRevert(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tx == nil || m.tx.Tx.ID != id {
		return
	}
	m.log.Warn("wifi management change not confirmed; reverting", "tx", id, "iface", m.tx.Tx.Interface)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	m.revertLocked(ctx)
}

func (m *Manager) revertLocked(ctx context.Context) Transaction {
	pt := m.tx
	if err := m.restoreLocked(ctx, pt); err != nil {
		pt.Tx.RevertError = err.Error()
		m.log.Error("revert of wifi management change incomplete", "tx", pt.Tx.ID, "err", err)
	}
	if err := wipe(m.cfg.FS, m.pendingPath()); err != nil {
		m.log.Error("remove pending wifi transaction file", "err", err)
	}
	pt.Tx.State = iface.TxReverted
	m.tx, m.txTimer = nil, nil
	t := pt.Tx
	m.last = &t
	return t
}

func (m *Manager) checkTx(id string) error {
	if m.tx == nil || m.tx.Tx.ID != id {
		return notFound("no pending Wi-Fi transaction %s", id)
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
	t := m.tx.Tx
	return &t
}

// PendingID returns the id of the pending transaction or "" (for the iface
// guard's cross-check).
func (m *Manager) PendingID() string {
	if t := m.Pending(); t != nil {
		return t.ID
	}
	return ""
}

// Transaction returns the pending or most recently finished transaction.
func (m *Manager) Transaction(id string) (Transaction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tx != nil && m.tx.Tx.ID == id {
		return m.tx.Tx, nil
	}
	if m.last != nil && m.last.ID == id {
		return *m.last, nil
	}
	return Transaction{}, notFound("no Wi-Fi transaction %s", id)
}

// Confirm commits the pending transaction. The client must call it over
// the (possibly new) network path, proving reachability.
func (m *Manager) Confirm(id string) (Transaction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkTx(id); err != nil {
		return Transaction{}, err
	}
	if m.txTimer != nil {
		m.txTimer.Stop()
	}
	if err := wipe(m.cfg.FS, m.pendingPath()); err != nil {
		return Transaction{}, unavailable("remove pending transaction: %v", err)
	}
	pt := m.tx
	pt.Tx.State = iface.TxConfirmed
	m.tx, m.txTimer = nil, nil
	t := pt.Tx
	m.last = &t
	m.log.Info("wifi management change confirmed", "tx", id)
	return t, nil
}

// Revert rolls the pending transaction back now.
func (m *Manager) Revert(id string) (Transaction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.checkTx(id); err != nil {
		return Transaction{}, err
	}
	if m.txTimer != nil {
		m.txTimer.Stop()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	return m.revertLocked(ctx), nil
}

// RecoverPending must run once at agent start before other changes: a
// transaction left by a previous run (crash, power loss) is reverted.
func (m *Manager) RecoverPending(ctx context.Context) (*Transaction, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var pt pendingTx
	found, err := sys.LoadJSON(m.cfg.FS, m.pendingPath(), &pt)
	if err != nil {
		m.log.Error("unreadable pending wifi transaction; discarding", "err", err)
		_ = wipe(m.cfg.FS, m.pendingPath())
		return nil, err
	}
	if !found {
		return nil, nil
	}
	m.tx = &pt
	t := m.revertLocked(ctx)
	m.log.Warn("reverted unconfirmed wifi management change from previous run", "tx", t.ID, "iface", t.Interface)
	return &t, nil
}

// Guard adapts the Manager to iface.ManagementGuard so callers that handle
// management transactions generically can treat Wi-Fi changes the same
// way. Before carries only the interface name.
func (m *Manager) Guard() iface.ManagementGuard { return guardAdapter{m} }

type guardAdapter struct{ m *Manager }

func toIfaceTx(t Transaction) iface.Transaction {
	return iface.Transaction{ID: t.ID, Link: t.Interface, Description: t.Description, State: t.State,
		CreatedAt: t.CreatedAt, Deadline: t.Deadline, Before: iface.Snapshot{Link: t.Interface, Exists: true}, RevertError: t.RevertError}
}

func (g guardAdapter) Pending() *iface.Transaction {
	t := g.m.Pending()
	if t == nil {
		return nil
	}
	it := toIfaceTx(*t)
	return &it
}

func (g guardAdapter) Confirm(id string) (iface.Transaction, error) {
	t, err := g.m.Confirm(id)
	return toIfaceTx(t), err
}

func (g guardAdapter) Revert(id string) (iface.Transaction, error) {
	t, err := g.m.Revert(id)
	return toIfaceTx(t), err
}

func (g guardAdapter) RecoverPending(ctx context.Context) (*iface.Transaction, error) {
	t, err := g.m.RecoverPending(ctx)
	if t == nil {
		return nil, err
	}
	it := toIfaceTx(*t)
	return &it, err
}
