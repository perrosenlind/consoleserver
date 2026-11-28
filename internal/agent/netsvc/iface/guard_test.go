package iface

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const pendingFile = "/var/lib/csd/netsvc/iface-pending.json"

var mgmtStatic = StaticRequest{Addrs: []netip.Prefix{pfx("192.0.2.20/24")}, Gateway: addr("192.0.2.254")}

func assertEth0Original(t *testing.T, e *env) {
	t.Helper()
	a := linkAddrs(t, e.nl, "eth0")
	if len(a) != 2 || !slices.Contains(a, pfx("192.0.2.10/24")) || !slices.Contains(a, pfx("fe80::1/64")) {
		t.Fatalf("eth0 addrs not restored: %v", a)
	}
	routes, _ := e.nl.Routes()
	if len(routes) != 1 || routes[0].Gateway != addr("192.0.2.1") {
		t.Fatalf("routes not restored: %+v", routes)
	}
	if l, _ := e.nl.LinkByName("eth0"); !l.AdminUp {
		t.Fatal("eth0 not up after revert")
	}
}

func TestGuardAutoRevert(t *testing.T) {
	e := newEnv(t)
	res, err := e.m.SetStatic(context.Background(), "eth0", mgmtStatic)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Pending || res.Transaction == nil || !res.Transaction.Deadline.Equal(e.clock.Now().Add(DefaultRevertAfter)) {
		t.Fatalf("result %+v", res)
	}
	if !slices.Contains(linkAddrs(t, e.nl, "eth0"), pfx("192.0.2.20/24")) {
		t.Fatal("change not applied")
	}
	if _, ok := e.fs.Get(pendingFile); !ok || e.fs.Mode(pendingFile) != 0o600 {
		t.Fatal("pending file missing or wrong mode")
	}
	if p := e.m.Pending(); p == nil || p.ID != res.Transaction.ID || p.State != TxPending {
		t.Fatalf("pending %+v", p)
	}
	e.clock.Advance(DefaultRevertAfter - time.Second)
	if e.m.Pending() == nil {
		t.Fatal("reverted too early")
	}
	e.clock.Advance(time.Second)
	if e.m.Pending() != nil {
		t.Fatal("not reverted at deadline")
	}
	assertEth0Original(t, e)
	if _, ok := e.fs.Get(pendingFile); ok {
		t.Fatal("pending file left")
	}
	// Stale timer id is ignored.
	e.m.autoRevert(res.Transaction.ID)
}

func TestGuardConfirm(t *testing.T) {
	e := newEnv(t)
	req := mgmtStatic
	req.Persistent = true
	res, err := e.m.SetStatic(context.Background(), "eth0", req)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := e.store.Get(PersistKindIface, "eth0"); ok {
		t.Fatal("persisted before confirm")
	}
	if _, err := e.m.Confirm("tx-bogus"); code(err) != contracts.ErrNotFound {
		t.Fatalf("bogus confirm: %v", err)
	}
	tx, err := e.m.Confirm(res.Transaction.ID)
	if err != nil || tx.State != TxConfirmed {
		t.Fatalf("%+v %v", tx, err)
	}
	if _, ok := e.store.Get(PersistKindIface, "eth0"); !ok {
		t.Fatal("not persisted on confirm")
	}
	e.clock.Advance(time.Hour)
	if !slices.Contains(linkAddrs(t, e.nl, "eth0"), pfx("192.0.2.20/24")) {
		t.Fatal("confirmed change was reverted")
	}
	if _, ok := e.fs.Get(pendingFile); ok {
		t.Fatal("pending file left")
	}
	if _, err := e.m.Confirm(res.Transaction.ID); code(err) != contracts.ErrNotFound {
		t.Fatal("double confirm accepted")
	}
}

func TestGuardManualRevertAndConflict(t *testing.T) {
	e := newEnv(t)
	res, err := e.m.SetLink(context.Background(), "eth0", false, Options{RevertAfter: contracts.Duration(15 * time.Second)})
	if err != nil || !res.Pending {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := e.m.SetStatic(context.Background(), "eth0", mgmtStatic); code(err) != contracts.ErrConflict {
		t.Fatalf("second tx: %v", err)
	}
	// Non-management changes are still allowed while a tx is pending.
	if _, err := e.m.SetLink(context.Background(), "eth1", false, Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.Revert("tx-nope"); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	tx, err := e.m.Revert(res.Transaction.ID)
	if err != nil || tx.State != TxReverted {
		t.Fatalf("%+v %v", tx, err)
	}
	assertEth0Original(t, e)
	e.clock.Advance(time.Minute) // disarmed timer must not fire anything
}

func TestGuardCrashRecovery(t *testing.T) {
	e := newEnv(t)
	if _, err := e.m.SetStatic(context.Background(), "eth0", mgmtStatic); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash: a fresh manager on the same host state.
	m2 := New(Config{Netlink: e.nl, FS: e.fs, Runner: e.run, Clock: e.clock, Management: e.mgmt, DHCP: e.dhcp, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	tx, err := m2.RecoverPending(context.Background())
	if err != nil || tx == nil || tx.State != TxReverted {
		t.Fatalf("%+v %v", tx, err)
	}
	assertEth0Original(t, e)
	if tx, err := m2.RecoverPending(context.Background()); tx != nil || err != nil {
		t.Fatalf("second recover: %+v %v", tx, err)
	}
	e.fs.Set(pendingFile, "{corrupt")
	if _, err := m2.RecoverPending(context.Background()); err == nil {
		t.Fatal("corrupt file accepted")
	}
	if _, ok := e.fs.Get(pendingFile); ok {
		t.Fatal("corrupt file not removed")
	}
}

func TestGuardPersistFailureAppliesNothing(t *testing.T) {
	e := newEnv(t)
	e.fs.FailWrite[pendingFile] = errors.New("disk full")
	if _, err := e.m.SetStatic(context.Background(), "eth0", mgmtStatic); code(err) != contracts.ErrUnavailable {
		t.Fatalf("got %v", err)
	}
	assertEth0Original(t, e)
}

func TestGuardApplyFailureRollsBack(t *testing.T) {
	e := newEnv(t)
	e.nl.Fail["route replace 0.0.0.0/0 via 192.0.2.254"] = errors.New("ENETUNREACH")
	_, err := e.m.SetStatic(context.Background(), "eth0", mgmtStatic)
	if code(err) != contracts.ErrUnavailable {
		t.Fatalf("got %v", err)
	}
	assertEth0Original(t, e)
	if e.m.Pending() != nil {
		t.Fatal("tx left pending")
	}
	if _, ok := e.fs.Get(pendingFile); ok {
		t.Fatal("pending file left")
	}
}

func TestGuardDHCPOnManagement(t *testing.T) {
	e := newEnv(t)
	e.dhcp.acquire = []fakeResult{{l: testLeaseFor("192.0.2.50/24", e.clock.Now())}}
	res, err := e.m.EnableDHCP(context.Background(), "eth0", Options{})
	if err != nil || !res.Pending {
		t.Fatalf("%+v %v", res, err)
	}
	waitFor(t, "lease", func() bool { return slices.Contains(linkAddrs(t, e.nl, "eth0"), pfx("192.0.2.50/24")) })
	if _, err := e.m.Revert(res.Transaction.ID); err != nil {
		t.Fatal(err)
	}
	if e.m.dhcpRunning("eth0") {
		t.Fatal("dhcp still running after revert")
	}
	if slices.Contains(linkAddrs(t, e.nl, "eth0"), pfx("192.0.2.50/24")) {
		t.Fatal("lease address left")
	}

	// Disabling DHCP on management and reverting restarts the client.
	e.dhcp.acquire = []fakeResult{{err: errors.New("pending")}}
	e.m.mu.Lock()
	e.m.startDHCPLocked("eth0")
	e.m.mu.Unlock()
	res, err = e.m.DisableDHCP(context.Background(), "eth0", Options{})
	if err != nil || !res.Pending || !res.Transaction.Before.DHCP {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := e.m.Revert(res.Transaction.ID); err != nil {
		t.Fatal(err)
	}
	if !e.m.dhcpRunning("eth0") {
		t.Fatal("dhcp not restarted by revert")
	}
}

func TestGuardDeleteManagementVLAN(t *testing.T) {
	e := newEnv(t)
	if _, err := e.m.CreateVLAN(context.Background(), VLANSpec{Parent: "eth0", ID: 99}); err != nil {
		t.Fatal(err)
	}
	_ = e.nl.AddrAdd("eth0.99", pfx("198.51.100.99/24"))
	e.mgmt.Set("eth0", "eth0.99")
	res, err := e.m.DeleteVLAN(context.Background(), "eth0.99", Options{})
	if err != nil || !res.Pending {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := e.nl.LinkByName("eth0.99"); err == nil {
		t.Fatal("not deleted")
	}
	e.clock.Advance(DefaultRevertAfter)
	l, err := e.nl.LinkByName("eth0.99")
	if err != nil || l.VLANID != 99 || !slices.Contains(l.Addrs, pfx("198.51.100.99/24")) {
		t.Fatalf("vlan not recreated: %+v %v", l, err)
	}
}

func TestRestoreEdgeCases(t *testing.T) {
	e := newEnv(t)
	e.m.mu.Lock()
	defer e.m.mu.Unlock()
	// Snapshot of a non-existent link that now exists: delete it.
	_ = e.nl.AddVLAN("eth1", 3, "eth1.3")
	if err := e.m.restore(Snapshot{Link: "eth1.3"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.nl.LinkByName("eth1.3"); err == nil {
		t.Fatal("not deleted")
	}
	if err := e.m.restore(Snapshot{Link: "eth1.3"}); err != nil {
		t.Fatal(err)
	}
	if err := e.m.restore(Snapshot{Link: "gone0", Exists: true}); err == nil {
		t.Fatal("vanished physical link should error")
	}
	e.nl.Fail["link add"] = errors.New("x")
	if err := e.m.restore(Snapshot{Link: "gone0.5", Exists: true, Parent: "gone0", VLANID: 5}); err == nil {
		t.Fatal("recreate failure should error")
	}
	delete(e.nl.Fail, "link add")
	e.nl.Fail["addr add"] = errors.New("x")
	e.nl.Fail["link set"] = errors.New("x")
	e.nl.Fail["route replace"] = errors.New("x")
	e.nl.Fail["addr del"] = errors.New("x")
	err := e.m.restore(Snapshot{Link: "eth0", Exists: true, AdminUp: true, Addrs: []netip.Prefix{pfx("192.0.2.11/24")},
		Routes: []sys.Route{{Link: "eth0", Dst: pfx("0.0.0.0/0"), Gateway: addr("192.0.2.1")}}})
	if err == nil {
		t.Fatal("errors not reported")
	}
	if s, err := e.m.snapshot("nope0"); err != nil || s.Exists {
		t.Fatalf("snapshot of missing link: %+v %v", s, err)
	}
}

func TestRevertErrorRecorded(t *testing.T) {
	e := newEnv(t)
	res, err := e.m.SetStatic(context.Background(), "eth0", mgmtStatic)
	if err != nil {
		t.Fatal(err)
	}
	e.nl.Fail["addr add 192.0.2.10/24"] = errors.New("EPERM")
	tx, err := e.m.Revert(res.Transaction.ID)
	if err != nil || tx.RevertError == "" {
		t.Fatalf("%+v %v", tx, err)
	}
}

func TestCloseKeepsPending(t *testing.T) {
	e := newEnv(t)
	if _, err := e.m.SetStatic(context.Background(), "eth0", mgmtStatic); err != nil {
		t.Fatal(err)
	}
	e.m.Close()
	if _, ok := e.fs.Get(pendingFile); !ok {
		t.Fatal("pending file must survive Close for crash-revert")
	}
}
