package wificlient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/iface"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const (
	netplanUUID = "11111111-1111-4111-8111-111111111111"
	netplanPSK  = "lab-netplan-secret"
	testPSK     = "field-pass-0001"
	stateDir    = "/var/lib/csd/netsvc"
)

type fakeAPs struct{ m map[string]string }

func (f *fakeAPs) RadioAP(i string) string { return f.m[i] }

type env struct {
	t      *testing.T
	m      *Manager
	r      *systest.Runner
	fs     *systest.FS
	nm     *fakeNM
	clk    *systest.Clock
	mgmt   *sys.ManagementSet
	aps    *fakeAPs
	fb     *fakeFallback
	ifaceP string
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, r: systest.NewRunner(), fs: systest.NewFS(), clk: systest.NewClock(), mgmt: sys.NewManagementSet("wlan0"),
		aps: &fakeAPs{m: map[string]string{}}}
	e.fb = &fakeFallback{}
	e.nm = newFakeNM(t, e.fs)
	e.nm.install(e.r)
	b := readFixture(t, "iw-list-bcm43430.txt")
	e.nm.iwList, e.nm.iwDev = b, readFixture(t, "iw-dev.txt")
	// The reference device: netplan-generated connection active on wlan0.
	e.nm.add(&fakeConn{name: "netplan-wlan0-LabNet", uuid: netplanUUID, autoconnect: true, device: "wlan0",
		filename: "/run/NetworkManager/system-connections/netplan-wlan0-LabNet.nmconnection", psk: netplanPSK,
		settings: map[string]string{"802-11-wireless.ssid": "LabNet", "802-11-wireless.mode": "infrastructure",
			"802-11-wireless-security.key-mgmt": "wpa-psk", "802-11-wireless-security.psk-flags": "0 (none)",
			"ipv4.method": "auto", "ipv6.method": "auto", "connection.interface-name": "wlan0"}})
	e.m = e.newManager()
	return e
}

func (e *env) newManager() *Manager {
	return New(Config{Runner: e.r, FS: e.fs, Clock: e.clk, Mgmt: e.mgmt, Log: quietLog(), StateDir: stateDir,
		IfacePending: func() string { return e.ifaceP }, APs: e.aps, Fallback: e.fb})
}

func readFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := readFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// noSecretInArgv asserts that no recorded command carries a secret in its
// argv or stdin.
func (e *env) noSecretInArgv(secrets ...string) {
	e.t.Helper()
	for _, c := range e.r.Calls() {
		for _, s := range secrets {
			for _, a := range c.Argv() {
				if strings.Contains(a, s) {
					e.t.Fatalf("secret on command line: %v", c.Argv())
				}
			}
			if strings.Contains(string(c.Stdin), s) {
				e.t.Fatalf("secret on stdin: %v", c.Argv())
			}
		}
	}
}

func (e *env) cmdLines() []string {
	var out []string
	for _, c := range e.r.Calls() {
		out = append(out, strings.Join(c.Argv(), " "))
	}
	return out
}

func (e *env) ran(sub string) bool {
	for _, l := range e.cmdLines() {
		if strings.Contains(l, sub) {
			return true
		}
	}
	return false
}

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func ptr[T any](v T) *T { return &v }

func (e *env) create(name, ssid string, extra func(*ProfileRequest)) Profile {
	e.t.Helper()
	r := ProfileRequest{Name: name, SSID: ssid, Security: SecWPA2, Passphrase: testPSK}
	if extra != nil {
		extra(&r)
	}
	res, err := e.m.Create(context.Background(), r)
	if err != nil {
		e.t.Fatal(err)
	}
	return *res.Profile
}

func TestCreateWritesKeyfileWithoutDisturbing(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.create("Field-AP", "Field-AP: 5G", func(r *ProfileRequest) { r.Hidden = true })
	if !p.Managed || p.Storage != StorageCSD || !p.HasPassphrase || p.Active || p.AutoconnectPriority != priorityTop || p.Name != "Field-AP" ||
		p.SSID != "Field-AP: 5G" || !p.Hidden || p.AutoconnectRetries != 0 || !p.Autoconnect {
		t.Fatalf("%+v", p)
	}
	path := e.m.keyfilePath(p.ID)
	if e.fs.Mode(path) != 0o600 {
		t.Fatalf("mode %v", e.fs.Mode(path))
	}
	body, _ := e.fs.Get(path)
	if !strings.Contains(body, "psk="+testPSK) || !strings.Contains(body, "autoconnect-retries=0") || !strings.Contains(body, "hidden=true") {
		t.Fatal(body)
	}
	if !e.ran("env LC_ALL=C.UTF-8 LANGUAGE=C nmcli connection load " + path) {
		t.Fatal(e.cmdLines())
	}
	if e.ran("connection up") || e.nm.active("wlan0") != netplanUUID {
		t.Fatal("creating a profile must not change the current connection")
	}
	e.noSecretInArgv(testPSK, netplanPSK)
	var st stateFile
	if _, err := sys.LoadJSON(e.fs, stateDir+"/wificlient.json", &st); err != nil || len(st.Managed) != 1 || st.Managed[0] != p.ID {
		t.Fatal(st, err)
	}
	// A second profile is appended below the first.
	q := e.create("Depot", "Depot", func(r *ProfileRequest) { r.Security = SecWPA3; r.Passphrase = "depot-pass-wpa3-xyz" })
	if q.AutoconnectPriority != priorityTop-priorityStep || q.Security != SecWPA3 {
		t.Fatalf("%+v", q)
	}
	list, err := e.m.List(ctx)
	if err != nil || len(list) != 3 || list[0].ID != p.ID || list[2].ID != netplanUUID {
		t.Fatalf("%+v %v", list, err)
	}
	ext := list[2]
	if ext.Managed || ext.Storage != StorageNetplan || !ext.IsManagement || !ext.Active || ext.ActiveDevice != "wlan0" || !ext.HasPassphrase {
		t.Fatalf("%+v", ext)
	}
	// Getting a profile works and validates ids.
	if g, err := e.m.Get(ctx, p.ID); err != nil || g.ID != p.ID {
		t.Fatal(g, err)
	}
	if _, err := e.m.Get(ctx, "../etc"); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := e.m.Get(ctx, "nope"); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	// State survives a new Manager.
	if m2 := e.newManager(); !m2.isManaged(p.ID) {
		t.Fatal("state not reloaded")
	}
}

func TestCreateValidation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	bad := []ProfileRequest{
		{SSID: ""},
		{SSID: strings.Repeat("x", 33)},
		{SSID: "Bad\x01"},
		{SSID: "LabNet", Security: SecEnterprise},
		{SSID: "LabNet", Security: "wep"},
		{SSID: "LabNet", Passphrase: "short"},
		{SSID: "LabNet", Security: SecNone, Passphrase: testPSK},
		{SSID: "LabNet", Passphrase: testPSK, Interface: "bad/if"},
		{SSID: "LabNet", Passphrase: testPSK, Priority: ptr(5000)},
		{SSID: "LabNet", Passphrase: testPSK, IPv4: IPv4{Method: "manual"}},
		{SSID: "LabNet", Passphrase: testPSK, IPv4: IPv4{Method: "dhcp"}},
		{SSID: "LabNet", Passphrase: testPSK, IPv4: IPv4{Method: "auto", Gateway: mustAddr("192.0.2.1")}},
		{SSID: "LabNet", Passphrase: testPSK, IPv4: IPv4{Method: "manual", Address: mustPrefix("192.0.2.5/24"), Gateway: mustAddr("198.51.100.1")}},
		{SSID: "LabNet", Passphrase: testPSK, IPv4: IPv4{DNS: []netipAddr{mustAddr("2001:db8::1")}}},
		{SSID: "LabNet", Passphrase: testPSK, IPv6: IPv6{Method: "manual"}},
		{SSID: "LabNet", Passphrase: testPSK, Metered: "maybe"},
		{SSID: "LabNet", Passphrase: testPSK, MACRandomization: "always"},
		{Name: " spaced", SSID: "LabNet", Passphrase: testPSK},
		{Name: "bad\nname", SSID: "LabNet", Passphrase: testPSK},
		{SSID: "LabNet", Security: SecWPA2, Passphrase: "pässword"},
	}
	for i, r := range bad {
		if _, err := e.m.Create(ctx, r); code(err) != contracts.ErrInvalid {
			t.Errorf("%d: want invalid, got %v", i, err)
		}
	}
	// 64 hex digits is a raw PSK.
	if _, err := e.m.Create(ctx, ProfileRequest{SSID: "HexNet", Passphrase: Secret(strings.Repeat("ab", 32))}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.Create(ctx, ProfileRequest{SSID: "HexNet", Passphrase: testPSK}); code(err) != contracts.ErrConflict {
		t.Fatal("duplicate name", err)
	}
	if _, err := e.m.Create(ctx, ProfileRequest{SSID: "Open-Lab", Security: SecNone,
		IPv4: IPv4{Method: "manual", Address: mustPrefix("192.0.2.5/24"), Gateway: mustAddr("192.0.2.1"), DNS: []netipAddr{mustAddr("192.0.2.53")}}}); err != nil {
		t.Fatal(err)
	}
	e.m.cfg.MaxProfiles = 2
	if _, err := e.m.Create(ctx, ProfileRequest{SSID: "Third", Passphrase: testPSK}); code(err) != contracts.ErrResourceLimit {
		t.Fatal(err)
	}
}

func TestCreateLoadFailureRollsBack(t *testing.T) {
	e := newEnv(t)
	e.nm.fail["connection load"] = errors.New("boom")
	if _, err := e.m.Create(context.Background(), ProfileRequest{SSID: "LabNet2", Passphrase: testPSK}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	for _, p := range e.fs.Paths() {
		if strings.Contains(p, "csd-") {
			t.Fatal("keyfile left behind", p)
		}
	}
	delete(e.nm.fail, "connection load")
	e.fs.FailWrite[stateDir+"/wificlient.json"] = errors.New("ro")
	if _, err := e.m.Create(context.Background(), ProfileRequest{SSID: "LabNet2", Passphrase: testPSK}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	if len(e.m.st.Managed) != 0 {
		t.Fatal(e.m.st.Managed)
	}
}

func TestRadioBusyWithServiceAP(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.aps.m["wlan0"] = "lab-ap"
	_, err := e.m.Create(ctx, ProfileRequest{SSID: "Depot", Passphrase: testPSK})
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrConflict || ce.Details["reason"] != "radio_busy" {
		t.Fatal(err)
	}
	// The fallback AP is exempt: in the field the operator joins it to add
	// the local network.
	e.aps.m["wlan0"] = e.fb.APID()
	if _, err := e.m.Create(ctx, ProfileRequest{SSID: "Depot", Passphrase: testPSK}); err != nil {
		t.Fatal(err)
	}
	// A radio that supports AP+STA concurrently is fine.
	e.aps.m["wlan0"] = "lab-ap"
	e.nm.iwList = strings.Replace(readFixture(t, "iw-list-concurrent.txt"), "phy1", "phy0", 1)
	if _, err := e.m.Create(ctx, ProfileRequest{SSID: "Depot2", Passphrase: testPSK}); err != nil {
		t.Fatal(err)
	}
	// iw failing means capability unknown: refuse.
	e.nm.fail["iw list"] = errors.New("no iw")
	if _, err := e.m.Create(ctx, ProfileRequest{SSID: "Depot3", Passphrase: testPSK}); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
}

func TestUpdateInactiveKeepsPassphrase(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.create("Depot", "Depot", nil)
	e.r.Reset()
	res, err := e.m.Update(ctx, p.ID, ProfileRequest{Name: "Depot-1", SSID: "Depot", Priority: ptr(42), Metered: "yes"})
	if err != nil || res.Pending || res.Profile.Name != "Depot-1" || res.Profile.AutoconnectPriority != 42 || !res.Profile.HasPassphrase {
		t.Fatal(res, err)
	}
	k, _ := e.m.readKeyfile(p.ID)
	if k.PSK != testPSK || k.UUID != p.ID || k.ID != "csd-Depot-1" {
		t.Fatalf("%+v", k)
	}
	if e.ran("connection up") || e.ran("connection modify") {
		t.Fatal(e.cmdLines())
	}
	// New passphrase replaces; never on argv.
	if _, err := e.m.Update(ctx, p.ID, ProfileRequest{Name: "Depot-1", SSID: "Depot", Passphrase: "brand-new-pass"}); err != nil {
		t.Fatal(err)
	}
	if k, _ := e.m.readKeyfile(p.ID); k.PSK != "brand-new-pass" || k.Priority != 42 {
		t.Fatalf("%+v", k)
	}
	e.noSecretInArgv("brand-new-pass", testPSK)
	// Open -> secured needs a passphrase.
	if _, err := e.m.Update(ctx, p.ID, ProfileRequest{Name: "Depot-1", SSID: "Depot", Security: SecNone}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.Update(ctx, p.ID, ProfileRequest{Name: "Depot-1", SSID: "Depot"}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := e.m.Update(ctx, p.ID, ProfileRequest{SSID: "Depot", Security: SecNone, Passphrase: testPSK}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := e.m.Update(ctx, p.ID, ProfileRequest{SSID: "Depot", Passphrase: "short"}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	// Update errors.
	if _, err := e.m.Update(ctx, netplanUUID, ProfileRequest{SSID: "LabNet", Passphrase: testPSK}); code(err) != contracts.ErrForbidden {
		t.Fatal("external profiles are read-only", err)
	}
	if _, err := e.m.Update(ctx, "missing", ProfileRequest{SSID: "X", Passphrase: testPSK}); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := e.m.Update(ctx, p.ID, ProfileRequest{SSID: ""}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	q := e.create("Other", "Other", nil)
	if _, err := e.m.Update(ctx, q.ID, ProfileRequest{Name: "Depot-1", SSID: "Other", Passphrase: testPSK}); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	// Changing the interface onto a busy radio is refused.
	e.aps.m["wlan1"] = "lab-ap"
	if _, err := e.m.Update(ctx, q.ID, ProfileRequest{Name: "Other", SSID: "Other", Interface: "wlan1"}); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	// Load failure restores the previous definition.
	e.nm.fail["connection load"] = errors.New("boom")
	if _, err := e.m.Update(ctx, q.ID, ProfileRequest{Name: "Other", SSID: "Other2"}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	delete(e.nm.fail, "connection load")
	if k, _ := e.m.readKeyfile(q.ID); k.SSID != "Other" {
		t.Fatal("previous keyfile not restored", k.SSID)
	}
}

// makeManagedActive creates a csd profile and makes it the active
// management connection on wlan0.
func (e *env) makeManagedActive() Profile {
	e.t.Helper()
	p := e.create("LabNet", "LabNet", func(r *ProfileRequest) { r.Interface = "wlan0" })
	e.mgmt.Set()
	if _, err := e.m.Connect(context.Background(), p.ID, Options{}); err != nil {
		e.t.Fatal(err)
	}
	e.mgmt.Set("wlan0")
	if e.nm.active("wlan0") != p.ID {
		e.t.Fatal("not active")
	}
	return p
}

func TestUpdateActiveManagementAutoReverts(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.makeManagedActive()
	before, _ := e.fs.Get(e.m.keyfilePath(p.ID))
	// Priority-only change: no reactivation, no transaction.
	res, err := e.m.Update(ctx, p.ID, ProfileRequest{Name: "LabNet", SSID: "LabNet", Interface: "wlan0", Priority: ptr(500)})
	if err != nil || res.Pending {
		t.Fatal(res, err)
	}
	before, _ = e.fs.Get(e.m.keyfilePath(p.ID))
	e.r.Reset()
	res, err = e.m.Update(ctx, p.ID, ProfileRequest{Name: "LabNet", SSID: "LabNet", Interface: "wlan0", Passphrase: "changed-pass-1",
		IPv4: IPv4{Method: "manual", Address: mustPrefix("192.0.2.77/24")}})
	if err != nil || !res.Pending || res.Transaction == nil || res.Transaction.Interface != "wlan0" || res.Transaction.PreviousConnection != p.ID {
		t.Fatal(res, err)
	}
	if res.Transaction.Deadline.Sub(res.Transaction.CreatedAt) != DefaultRevertAfter {
		t.Fatal("default window")
	}
	if !e.ran("connection up uuid " + p.ID + " ifname wlan0") {
		t.Fatal(e.cmdLines())
	}
	// Pending file is 0600, contains the snapshot; the API view does not.
	if e.fs.Mode(e.m.pendingPath()) != 0o600 {
		t.Fatal("pending mode")
	}
	raw, _ := json.Marshal(e.m.Pending())
	if strings.Contains(string(raw), testPSK) || strings.Contains(string(raw), "changed-pass") || strings.Contains(string(raw), "keyfile") {
		t.Fatal(string(raw))
	}
	// A second guarded change is refused while one is pending.
	if _, err := e.m.Disconnect(ctx, p.ID, Options{}); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	// Status reports the pending transaction on the device.
	st, _ := e.m.Status(ctx)
	if len(st.Devices) != 1 || st.Devices[0].Transaction == nil {
		t.Fatalf("%+v", st)
	}
	e.clk.Advance(DefaultRevertAfter)
	if e.m.Pending() != nil {
		t.Fatal("not reverted")
	}
	after, _ := e.fs.Get(e.m.keyfilePath(p.ID))
	if after != before {
		t.Fatalf("keyfile not restored:\n%s", after)
	}
	if _, ok := e.fs.Get(e.m.pendingPath()); ok {
		t.Fatal("pending file left")
	}
	if tx, err := e.m.Transaction(res.Transaction.ID); err != nil || tx.State != iface.TxReverted {
		t.Fatal(tx, err)
	}
	e.noSecretInArgv("changed-pass-1", testPSK)
}

func TestUpdateActiveManagementConfirm(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.makeManagedActive()
	res, err := e.m.Update(ctx, p.ID, ProfileRequest{Name: "LabNet", SSID: "LabNet", Interface: "wlan0", Hidden: true, RevertAfter: contracts.Duration(30 * time.Second)})
	if err != nil || !res.Pending {
		t.Fatal(res, err)
	}
	tx, err := e.m.Confirm(res.Transaction.ID)
	if err != nil || tx.State != iface.TxConfirmed {
		t.Fatal(tx, err)
	}
	e.clk.Advance(time.Minute)
	if k, _ := e.m.readKeyfile(p.ID); !k.Hidden {
		t.Fatal("confirmed change reverted")
	}
	if _, err := e.m.Confirm(res.Transaction.ID); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := e.m.Update(ctx, p.ID, ProfileRequest{Name: "LabNet", SSID: "LabNet", Interface: "wlan0", Hidden: false, RevertAfter: contracts.Duration(time.Second)}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	// Activation failure reverts immediately.
	e.nm.upFails[p.ID] = true
	if _, err := e.m.Update(ctx, p.ID, ProfileRequest{Name: "LabNet", SSID: "LabNet", Interface: "wlan0", Hidden: false}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	if e.m.Pending() != nil {
		t.Fatal("failed apply must not stay pending")
	}
	if k, _ := e.m.readKeyfile(p.ID); !k.Hidden {
		t.Fatal("failed apply not rolled back")
	}
}

func TestIfaceTransactionBlocks(t *testing.T) {
	e := newEnv(t)
	q := e.create("Depot", "Depot", nil)
	e.ifaceP = "tx-0001"
	_, err := e.m.Connect(context.Background(), q.ID, Options{})
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrConflict || ce.Details["transaction_id"] != "tx-0001" {
		t.Fatal(err)
	}
}

func TestConnectManagementSwitchAndRevert(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	q := e.create("Depot", "Depot", nil)
	res, err := e.m.Connect(ctx, q.ID, Options{})
	if err != nil || !res.Pending || res.Transaction.PreviousConnection != netplanUUID || res.Profile == nil || !res.Profile.Active {
		t.Fatal(res, err)
	}
	if e.nm.active("wlan0") != q.ID {
		t.Fatal("not switched")
	}
	// Explicit revert reactivates the previous connection.
	tx, err := e.m.Revert(res.Transaction.ID)
	if err != nil || tx.State != iface.TxReverted || tx.RevertError != "" {
		t.Fatal(tx, err)
	}
	if e.nm.active("wlan0") != netplanUUID {
		t.Fatal("previous connection not restored")
	}
	if _, err := e.m.Revert(tx.ID); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	// Connecting to the already active profile is a no-op.
	if res, err := e.m.Connect(ctx, netplanUUID, Options{}); err != nil || res.Pending {
		t.Fatal(res, err)
	}
	// Activation failure: immediate revert, error returned.
	e.nm.upFails[q.ID] = true
	if _, err := e.m.Connect(ctx, q.ID, Options{}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	if e.nm.active("wlan0") != netplanUUID || e.m.Pending() != nil {
		t.Fatal("not rolled back")
	}
	// Errors.
	if _, err := e.m.Connect(ctx, "bad id!", Options{}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := e.m.Connect(ctx, "missing", Options{}); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := e.m.Connect(ctx, q.ID, Options{Interface: "bad/x"}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := e.m.Connect(ctx, netplanUUID, Options{Interface: "wlan1"}); code(err) != contracts.ErrInvalid {
		t.Fatal("bound to wlan0", err)
	}
	e.aps.m["wlan0"] = "lab-ap"
	if _, err := e.m.Connect(ctx, q.ID, Options{}); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
}

func TestConnectFromDisconnectedRevertsToDisconnected(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.dropLink()
	q := e.create("Depot", "Depot", nil)
	res, err := e.m.Connect(ctx, q.ID, Options{})
	if err != nil || !res.Pending || res.Transaction.PreviousConnection != "" {
		t.Fatal(res, err)
	}
	e.clk.Advance(DefaultRevertAfter)
	if e.nm.active("wlan0") != "" || !e.ran("connection down uuid "+q.ID) || e.ran("device disconnect") {
		t.Fatal(e.cmdLines())
	}
}

func TestAdoptThenDeleteCopyRefused(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	res, err := e.m.Adopt(ctx, netplanUUID, AdoptRequest{})
	if err != nil {
		t.Fatal(err)
	}
	// The original no longer autoconnects, so the copy is the only way back.
	_, err = e.m.Delete(ctx, res.Profile.ID, Options{})
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Details["reason"] != "last_management_network" {
		t.Fatal(err)
	}
	_, err = e.m.Update(ctx, res.Profile.ID, ProfileRequest{Name: res.Profile.Name, SSID: "LabNet", Interface: "wlan0", Autoconnect: ptr(false)})
	if !errors.As(err, &ce) || ce.Details["reason"] != "last_management_network" {
		t.Fatal(err)
	}
	// With a second autoconnecting network it is fine.
	e.create("Depot", "Depot", nil)
	if _, err := e.m.Update(ctx, res.Profile.ID, ProfileRequest{Name: res.Profile.Name, SSID: "LabNet", Interface: "wlan0", Autoconnect: ptr(false)}); err != nil {
		t.Fatal(err)
	}
}

func TestWipeOSFS(t *testing.T) {
	dir := t.TempDir()
	fs := sys.OSFS{Root: dir}
	if err := fs.WriteFile("/s.json", []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := wipe(fs, "/s.json"); err != nil {
		t.Fatal(err)
	}
	if sys.Exists(fs, "/s.json") {
		t.Fatal("not removed")
	}
}

func TestConnectNonManagementDirect(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.mgmt.Set("eth0")
	q := e.create("Depot", "Depot", nil)
	res, err := e.m.Connect(ctx, q.ID, Options{Interface: "wlan0"})
	if err != nil || res.Pending || !res.Profile.Active {
		t.Fatal(res, err)
	}
	if res, err := e.m.Disconnect(ctx, q.ID, Options{}); err != nil || res.Pending || res.Profile.Active {
		t.Fatal(res, err)
	}
	if _, err := e.m.Disconnect(ctx, q.ID, Options{}); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	e.nm.upFails[q.ID] = true
	if _, err := e.m.Connect(ctx, q.ID, Options{}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	// Two Wi-Fi devices and an unbound profile: interface required.
	e.nm.devs["wlan1"] = "disconnected"
	if _, err := e.m.Connect(ctx, q.ID, Options{}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
}

func TestDisconnectManagementGuarded(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	res, err := e.m.Disconnect(ctx, netplanUUID, Options{RevertAfter: contracts.Duration(20 * time.Second)})
	if err != nil || !res.Pending {
		t.Fatal(res, err)
	}
	if e.nm.active("wlan0") != "" {
		t.Fatal("still active")
	}
	e.clk.Advance(20 * time.Second)
	if e.nm.active("wlan0") != netplanUUID {
		t.Fatal("not reconnected by revert")
	}
	for _, id := range []string{"bad id!", "missing"} {
		if _, err := e.m.Disconnect(ctx, id, Options{}); err == nil {
			t.Fatal(id)
		}
	}
}

func TestDeleteRules(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if _, err := e.m.Delete(ctx, netplanUUID, Options{}); code(err) != contracts.ErrForbidden {
		t.Fatal("external", err)
	}
	if _, err := e.m.Delete(ctx, "missing", Options{}); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := e.m.Delete(ctx, "bad id!", Options{}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	q := e.create("Depot", "Depot", nil)
	res, err := e.m.Delete(ctx, q.ID, Options{})
	if err != nil || res.Pending || e.m.isManaged(q.ID) || e.nm.get(q.ID) != nil {
		t.Fatal(res, err)
	}
	if _, ok := e.fs.Get(e.m.keyfilePath(q.ID)); ok {
		t.Fatal("keyfile left")
	}
	e.nm.fail["connection delete"] = errors.New("boom")
	q = e.create("Depot", "Depot", nil)
	if _, err := e.m.Delete(ctx, q.ID, Options{}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
}

func TestDeleteLastManagementNetworkRefused(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.create("LabNet", "LabNet", func(r *ProfileRequest) { r.Interface = "wlan0" })
	// Remove the netplan connection so the csd profile is the only one.
	e.nm.mu.Lock()
	delete(e.nm.conns, netplanUUID)
	e.nm.mu.Unlock()
	_, err := e.m.Delete(ctx, p.ID, Options{})
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrConflict || ce.Details["reason"] != "last_management_network" {
		t.Fatal(err)
	}
	// Not management: allowed.
	e.mgmt.Set("eth0")
	if _, err := e.m.Delete(ctx, p.ID, Options{}); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteActiveManagementRevertAndCrashRecovery(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	p := e.makeManagedActive()
	before, _ := e.fs.Get(e.m.keyfilePath(p.ID))
	res, err := e.m.Delete(ctx, p.ID, Options{})
	if err != nil || !res.Pending {
		t.Fatal(res, err)
	}
	if e.nm.get(p.ID) != nil || e.m.isManaged(p.ID) {
		t.Fatal("not deleted")
	}
	// Simulate an agent crash: a new Manager on the same disk reverts.
	m2 := e.newManager()
	tx, err := m2.RecoverPending(ctx)
	if err != nil || tx == nil || tx.ID != res.Transaction.ID || tx.State != iface.TxReverted {
		t.Fatal(tx, err)
	}
	after, _ := e.fs.Get(m2.keyfilePath(p.ID))
	if after != before || !m2.isManaged(p.ID) || e.nm.active("wlan0") != p.ID {
		t.Fatalf("crash revert incomplete: active=%s", e.nm.active("wlan0"))
	}
	if tx, err := m2.RecoverPending(ctx); tx != nil || err != nil {
		t.Fatal("second recover must be a no-op", tx, err)
	}
	// Corrupt pending file is discarded.
	e.fs.Set(stateDir+"/wificlient-pending.json", "{")
	if _, err := m2.RecoverPending(ctx); err == nil {
		t.Fatal("want error")
	}
	if _, ok := e.fs.Get(stateDir + "/wificlient-pending.json"); ok {
		t.Fatal("corrupt file kept")
	}
}

func TestPendingPersistFailure(t *testing.T) {
	e := newEnv(t)
	q := e.create("Depot", "Depot", nil)
	e.fs.FailWrite[stateDir+"/wificlient-pending.json"] = errors.New("ro")
	if _, err := e.m.Connect(context.Background(), q.ID, Options{}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	if e.nm.active("wlan0") != netplanUUID {
		t.Fatal("must not apply without persisted pending state")
	}
}

func TestRevertErrorReported(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	q := e.create("Depot", "Depot", nil)
	res, err := e.m.Connect(ctx, q.ID, Options{})
	if err != nil {
		t.Fatal(err)
	}
	e.nm.upFails[netplanUUID] = true
	tx, _ := e.m.Revert(res.Transaction.ID)
	if tx.RevertError == "" {
		t.Fatal("revert error expected")
	}
}

func TestGuardAdapter(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	g := e.m.Guard()
	if g.Pending() != nil || e.m.PendingID() != "" {
		t.Fatal("none pending")
	}
	q := e.create("Depot", "Depot", nil)
	res, _ := e.m.Connect(ctx, q.ID, Options{})
	if p := g.Pending(); p == nil || p.ID != res.Transaction.ID || p.Link != "wlan0" || e.m.PendingID() != p.ID {
		t.Fatal(p)
	}
	if tx, err := g.Confirm(res.Transaction.ID); err != nil || tx.State != iface.TxConfirmed {
		t.Fatal(tx, err)
	}
	res, _ = e.m.Connect(ctx, netplanUUID, Options{})
	if tx, err := g.Revert(res.Transaction.ID); err != nil || tx.State != iface.TxReverted {
		t.Fatal(tx, err)
	}
	if tx, err := g.RecoverPending(ctx); tx != nil || err != nil {
		t.Fatal(tx, err)
	}
	_, _ = e.m.Connect(ctx, netplanUUID, Options{})
	m2 := e.newManager()
	if tx, err := m2.Guard().RecoverPending(ctx); tx == nil || err != nil {
		t.Fatal(tx, err)
	}
}

func TestOrder(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.create("A", "A-Net", nil)
	b := e.create("B", "B-Net", nil)
	c := e.create("C", "C-Net", nil)
	list, err := e.m.Order(ctx, OrderRequest{IDs: []string{c.ID, a.ID, b.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if list[0].ID != c.ID || list[0].AutoconnectPriority != 700 || list[1].ID != a.ID || list[1].AutoconnectPriority != 690 ||
		list[2].ID != b.ID || list[2].AutoconnectPriority != 680 {
		t.Fatalf("%+v", list)
	}
	if e.nm.active("wlan0") != netplanUUID || e.m.Pending() != nil {
		t.Fatal("reorder must have no immediate effect")
	}
	for _, ids := range [][]string{{a.ID, b.ID}, {a.ID, b.ID, c.ID, netplanUUID}, {a.ID, a.ID, b.ID}} {
		if _, err := e.m.Order(ctx, OrderRequest{IDs: ids}); code(err) != contracts.ErrInvalid {
			t.Fatal(ids, err)
		}
	}
	e.nm.fail["connection load"] = errors.New("x")
	if _, err := e.m.Order(ctx, OrderRequest{IDs: []string{a.ID, b.ID, c.ID}}); err == nil {
		t.Fatal("want error")
	}
}

func TestBulkAndExport(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	items, err := e.m.Bulk(ctx, BulkRequest{Profiles: []ProfileRequest{
		{Name: "Site-A", SSID: "Site A", Passphrase: "site-a-pass", Connect: true},
		{SSID: "Bad", Passphrase: "x"},
		{Name: "Site-B", SSID: "Site;B", Security: SecNone, Hidden: true},
	}})
	if err != nil || len(items) != 3 || items[0].ID == "" || items[1].Error == nil || items[1].Name != "Bad" || items[2].ID == "" {
		t.Fatalf("%+v %v", items, err)
	}
	if e.ran("connection up") {
		t.Fatal("bulk import must not activate")
	}
	if _, err := e.m.Bulk(ctx, BulkRequest{}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	ex, err := e.m.Export(ctx)
	if err != nil || ex.Version != 1 || len(ex.Profiles) != 2 || ex.Profiles[0].Name != "Site-A" || ex.Profiles[1].SSID != "Site;B" {
		t.Fatalf("%+v %v", ex, err)
	}
	raw, _ := json.Marshal(ex)
	if strings.Contains(string(raw), "site-a-pass") || strings.Contains(string(raw), "passphrase") {
		t.Fatal(string(raw))
	}
	// Export re-imports cleanly into a fresh device (passphrases re-supplied).
	var back Export
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	e2 := newEnv(t)
	back.Profiles[0].Passphrase = "site-a-pass"
	if items, err := e2.m.Bulk(ctx, BulkRequest{Profiles: back.Profiles}); err != nil || items[0].Error != nil || items[1].Error != nil {
		t.Fatalf("%+v %v", items, err)
	}
	e.noSecretInArgv("site-a-pass")
}

func TestAdoptNetplanConnection(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	res, err := e.m.Adopt(ctx, netplanUUID, AdoptRequest{})
	if err != nil {
		t.Fatal(err)
	}
	p := res.Profile
	if !p.Managed || p.Name != "wlan0-LabNet" || p.SSID != "LabNet" || p.Interface != "wlan0" || p.Active || p.ID == netplanUUID {
		t.Fatalf("%+v", p)
	}
	if k, _ := e.m.readKeyfile(p.ID); k.PSK != netplanPSK {
		t.Fatal("PSK not carried over")
	}
	if e.nm.active("wlan0") != netplanUUID {
		t.Fatal("adopt must not interrupt the current connection")
	}
	if o := e.nm.get(netplanUUID); o.autoconnect {
		t.Fatal("original still autoconnects")
	}
	if !e.ran("-s -t -e yes -f 802-11-wireless-security.psk connection show uuid " + netplanUUID) {
		t.Fatal(e.cmdLines())
	}
	e.noSecretInArgv(netplanPSK)
	if _, err := e.m.Adopt(ctx, p.ID, AdoptRequest{}); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	for _, id := range []string{"bad id!", "missing"} {
		if _, err := e.m.Adopt(ctx, id, AdoptRequest{}); err == nil {
			t.Fatal(id)
		}
	}
}

func TestAdoptVariants(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.nm.add(&fakeConn{name: "Home", uuid: "22222222-2222-4222-8222-222222222222", autoconnect: true,
		filename: DefaultKeyfileDir + "/Home.nmconnection",
		settings: map[string]string{"802-11-wireless.ssid": "Home-Lab", "802-11-wireless-security.key-mgmt": "sae",
			"ipv4.method": "manual", "ipv4.addresses": "192.0.2.9/24", "ipv4.gateway": "192.0.2.1", "ipv6.method": "auto"}})
	// No stored secret and none given.
	if _, err := e.m.Adopt(ctx, "22222222-2222-4222-8222-222222222222", AdoptRequest{}); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	res, err := e.m.Adopt(ctx, "22222222-2222-4222-8222-222222222222", AdoptRequest{Name: "Home", Passphrase: "home-sae-pass", DisableOriginal: ptr(false), Priority: ptr(10)})
	if err != nil || res.Profile.Security != SecWPA3 || res.Profile.IPv4.Method != "manual" || res.Profile.AutoconnectPriority != 10 {
		t.Fatal(res, err)
	}
	if !e.nm.get("22222222-2222-4222-8222-222222222222").autoconnect {
		t.Fatal("original must stay enabled when disable_original=false")
	}
	e.nm.fail["802-11-wireless-security.psk connection show"] = errors.New("boom")
	if _, err := e.m.Adopt(ctx, netplanUUID, AdoptRequest{}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	e.noSecretInArgv("home-sae-pass")
}

func TestScanStatusRadios(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.nm.scan = readFixture(t, "scan.txt")
	q := e.create("Field", "Field-AP: 5G", nil)
	res, err := e.m.Scan(ctx, "wlan0", "yes")
	if err != nil || len(res) != 7 || res[0].Known != netplanUUID || res[1].Known != q.ID || res[2].Known != "" {
		t.Fatalf("%+v %v", res, err)
	}
	if !e.ran("device wifi list ifname wlan0 --rescan yes") {
		t.Fatal(e.cmdLines())
	}
	if _, err := e.m.Scan(ctx, "", "sometimes"); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := e.m.Scan(ctx, "bad/if", ""); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	e.nm.fail["device wifi list"] = errors.New("x")
	if _, err := e.m.Scan(ctx, "", ""); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	delete(e.nm.fail, "device wifi list")
	st, err := e.m.Status(ctx)
	if err != nil || len(st.Devices) != 1 {
		t.Fatal(st, err)
	}
	d := st.Devices[0]
	if d.Interface != "wlan0" || d.StateCode != 100 || d.State != "connected" || d.ConnectionUUID != netplanUUID || d.SSID != "LabNet" ||
		d.Signal != 82 || d.RateMbps != 130 || d.BSSID != "02:00:00:00:00:01" || !d.Management || d.Gateway != "192.0.2.1" ||
		len(d.Addresses) != 1 || len(d.DNS) != 1 {
		t.Fatalf("%+v", d)
	}
	e.aps.m["wlan0"] = "lab-ap"
	radios, err := e.m.Radios(ctx)
	if err != nil || len(radios) != 1 {
		t.Fatal(radios, err)
	}
	r := radios[0]
	if r.Interface != "wlan0" || r.Phy != "phy0" || !r.SupportsAP || r.ConcurrentAPStation || !r.Management || r.ServiceAP != "lab-ap" || r.NMState != "connected" {
		t.Fatalf("%+v", r)
	}
	e.nm.fail["device status"] = errors.New("x")
	if _, err := e.m.Radios(ctx); err == nil {
		t.Fatal("want error")
	}
	if _, err := e.m.Status(ctx); err == nil {
		t.Fatal("want error")
	}
	if _, err := e.m.List(ctx); err == nil {
		t.Fatal("want error")
	}
	delete(e.nm.fail, "device status")
	e.nm.fail["device show"] = errors.New("x")
	if st, _ := e.m.Status(ctx); st.Devices[0].State != "unknown" {
		t.Fatal(st)
	}
	e.nm.fail["connection show"] = errors.New("x")
	if _, err := e.m.List(ctx); err == nil {
		t.Fatal("want error")
	}
}

func TestShowFailureSkipsProfile(t *testing.T) {
	e := newEnv(t)
	e.nm.fail["connection show uuid "+netplanUUID] = errors.New("gone")
	list, err := e.m.List(context.Background())
	if err != nil || len(list) != 0 {
		t.Fatal(list, err)
	}
}

func TestNewWithCorruptState(t *testing.T) {
	e := newEnv(t)
	e.fs.Set(stateDir+"/wificlient.json", "{not json")
	m := e.newManager()
	if len(m.st.Managed) != 0 || m.st.Roaming.Fallback.After == 0 {
		t.Fatal(m.st)
	}
	m = New(Config{Runner: e.r, FS: e.fs})
	if m.cfg.StateDir == "" || m.cfg.KeyfileDir != DefaultKeyfileDir {
		t.Fatal(m.cfg)
	}
}

func TestHelpers(t *testing.T) {
	if u := newUUID(); len(u) != 36 || u[14] != '4' {
		t.Fatal(u)
	}
	if Secret("x").String() != "[redacted]" || Secret("x").GoString() != "[redacted]" {
		t.Fatal("redact")
	}
	if b, _ := json.Marshal(struct{ P Secret }{"x"}); string(b) != `{"P":"[redacted]"}` {
		t.Fatal(string(b))
	}
	if asErr(errors.New("x")).Code != contracts.ErrInternal || wrapNM("op", nil) != nil {
		t.Fatal("helpers")
	}
	if ce := asErr(invalid("x")); ce.Code != contracts.ErrInvalid {
		t.Fatal(ce)
	}
	if ValidatePassphrase(SecWPA3, strings.Repeat("a", 100)) != nil || ValidatePassphrase(SecWPA2, strings.Repeat("a", 100)) == nil {
		t.Fatal("lengths")
	}
	if apIfaceName("wlx0123456789ab") != "wlx0123456789ab" || apIfaceName("wlan0") != "wlan0ap" {
		t.Fatal(apIfaceName("wlx0123456789ab"))
	}
	if timePtr(time.Time{}) != nil {
		t.Fatal("timePtr")
	}
	fs := systest.NewFS()
	if wipe(fs, "/nope") != nil {
		t.Fatal("wipe missing")
	}
}

func TestNonUTF8SSIDRoundTrip(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.nm.scan = readFixture(t, "scan.txt")
	// Connect to the scan result with the invalid-UTF-8 SSID using its ssid_hex.
	res, err := e.m.Scan(ctx, "wlan0", "no")
	if err != nil {
		t.Fatal(err)
	}
	var bad ScanResult
	for _, r := range res {
		if r.SSIDHex != "" {
			bad = r
		}
	}
	if bad.SSID != `Caf\xe9 Wi\xfei` {
		t.Fatalf("%+v", bad)
	}
	p := e.create("", "ignored", func(r *ProfileRequest) { r.SSID, r.SSIDHex = bad.SSID, bad.SSIDHex })
	if p.Name != bad.SSID {
		t.Fatalf("name %q", p.Name)
	}
	// The keyfile holds the exact bytes (byte-list form), not the escaped text.
	b, err := e.fs.ReadFile(e.m.keyfilePath(p.ID))
	if err != nil {
		t.Fatal(err)
	}
	k, err := parseKeyfile(string(b))
	if err != nil || k.SSID != "Caf\xe9 Wi\xfei" {
		t.Fatalf("%q %v", k.SSID, err)
	}
	if !strings.Contains(string(b), "ssid=67;97;102;233;32;87;105;254;105;") {
		t.Fatalf("keyfile:\n%s", b)
	}
	// Listed escaped with the exact bytes alongside, and matched as known.
	profs, err := e.m.List(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got Profile
	for _, q := range profs {
		if q.ID == p.ID {
			got = q
		}
	}
	if got.SSID != bad.SSID || got.SSIDHex != bad.SSIDHex {
		t.Fatalf("%+v", got)
	}
	res, _ = e.m.Scan(ctx, "wlan0", "no")
	for _, r := range res {
		if r.SSIDHex == bad.SSIDHex && r.Known != p.ID {
			t.Fatalf("not matched as known: %+v", r)
		}
	}
	// Invalid ssid_hex values are rejected.
	for _, h := range []string{"zz", strings.Repeat("aa", 33)} {
		_, err := e.m.Create(ctx, ProfileRequest{SSIDHex: h, Security: SecWPA2, Passphrase: testPSK})
		if code(err) != contracts.ErrInvalid {
			t.Fatalf("%q: %v", h, err)
		}
	}
}
