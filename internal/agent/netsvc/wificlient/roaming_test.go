package wificlient

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type netipAddr = netip.Addr

func mustAddr(s string) netip.Addr     { return netip.MustParseAddr(s) }
func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func readFile(p string) (string, error) {
	b, err := os.ReadFile(p)
	return string(b), err
}

type fakeFallback struct {
	mu          sync.Mutex
	validateErr error
	startErr    error
	running     bool
	starts      []string // apIface/passphrase
	stops       int
}

func (f *fakeFallback) APID() string                  { return "sap-csd-fallback" }
func (f *fakeFallback) Validate(FallbackConfig) error { return f.validateErr }
func (f *fakeFallback) Start(_ context.Context, _ FallbackConfig, apIface, pass string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.startErr != nil {
		return f.startErr
	}
	f.running = true
	f.starts = append(f.starts, apIface+"/"+pass)
	return nil
}

func (f *fakeFallback) Stop(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = false
	f.stops++
	return nil
}

func (f *fakeFallback) isRunning() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running
}

const apPass = "fallback-ap-pass"

func fallbackCfg() FallbackConfig {
	return FallbackConfig{Enabled: true, Interface: "wlan0", APProfile: "field-ap", Address: mustPrefix("192.0.2.1/24"),
		RangeStart: mustAddr("192.0.2.100"), RangeEnd: mustAddr("192.0.2.150")}
}

func TestSetRoamingValidation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	bad := []RoamingUpdate{
		{Fallback: FallbackConfig{Enabled: true}},
		{Fallback: FallbackConfig{Enabled: true, Interface: "wlan0"}},
		{Fallback: FallbackConfig{Enabled: true, Interface: "wlan0", APProfile: "field-ap"}},
		{Fallback: FallbackConfig{Enabled: true, Interface: "wlan0", APProfile: "field-ap", Address: mustPrefix("192.0.2.0/24")}},
		{Fallback: func() FallbackConfig { c := fallbackCfg(); c.After = contracts.Duration(time.Second); return c }()},
		{Fallback: fallbackCfg()}, // no passphrase anywhere
		{Fallback: fallbackCfg(), APPassphrase: "short"},
		{Fallback: func() FallbackConfig { c := fallbackCfg(); c.Interface = "eth0"; return c }(), APPassphrase: apPass},
	}
	for i, u := range bad {
		if _, err := e.m.SetRoaming(ctx, u); code(err) != contracts.ErrInvalid {
			t.Errorf("%d: %v", i, err)
		}
	}
	e.fb.validateErr = contracts.Errf(contracts.ErrNotFound, "no AP profile field-ap")
	if _, err := e.m.SetRoaming(ctx, RoamingUpdate{Fallback: fallbackCfg(), APPassphrase: apPass}); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	e.fb.validateErr = nil
	st, err := e.m.SetRoaming(ctx, RoamingUpdate{Fallback: fallbackCfg(), APPassphrase: apPass})
	if err != nil || !st.HasAPPassphrase || st.Phase != PhaseClient || time.Duration(st.Config.Fallback.After) != 120*time.Second {
		t.Fatalf("%+v %v", st, err)
	}
	if e.fs.Mode(stateDir+"/wifi-fallback.secret") != 0o600 {
		t.Fatal("secret mode")
	}
	raw, _ := json.Marshal(st)
	if strings.Contains(string(raw), apPass) {
		t.Fatal("passphrase leaked")
	}
	// Updating without passphrase keeps the stored one.
	if st, err := e.m.SetRoaming(ctx, RoamingUpdate{Fallback: fallbackCfg()}); err != nil || !st.HasAPPassphrase {
		t.Fatal(st, err)
	}
	// Disabling wipes it.
	if st, err := e.m.SetRoaming(ctx, RoamingUpdate{}); err != nil || st.HasAPPassphrase || st.Phase != PhaseDisabled {
		t.Fatal(st, err)
	}
	// No Fallback implementation configured.
	e.m.cfg.Fallback = nil
	if _, err := e.m.SetRoaming(ctx, RoamingUpdate{Fallback: fallbackCfg(), APPassphrase: apPass}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	// Vault-backed passphrase via SecretSource.
	e.m.cfg.Fallback = e.fb
	e.m.cfg.SecretSource = func(id string) (string, error) {
		if id == "field-ap" {
			return "vault-ap-pass", nil
		}
		return "", errors.New("none")
	}
	if _, err := e.m.SetRoaming(ctx, RoamingUpdate{Fallback: fallbackCfg()}); err != nil {
		t.Fatal(err)
	}
	if e.m.fallbackSecret("field-ap") != "vault-ap-pass" {
		t.Fatal("secret source")
	}
	e.fs.FailWrite[stateDir+"/wificlient.json"] = errors.New("ro")
	if _, err := e.m.SetRoaming(ctx, RoamingUpdate{Fallback: fallbackCfg()}); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
}

// enableFallback configures the fallback with a disconnected radio.
func enableFallback(t *testing.T, e *env) {
	t.Helper()
	if _, err := e.m.SetRoaming(context.Background(), RoamingUpdate{Fallback: fallbackCfg(), APPassphrase: apPass}); err != nil {
		t.Fatal(err)
	}
}

func (e *env) dropLink() {
	e.nm.mu.Lock()
	for _, c := range e.nm.conns {
		c.device = ""
	}
	e.nm.mu.Unlock()
}

func TestFallbackStateMachineNonConcurrent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	refreshed := 0
	e.m.cfg.RefreshManagement = func() { refreshed++ }
	enableFallback(t, e)
	t0 := e.clk.Now()
	// Connected: nothing happens however long.
	e.m.step(ctx, t0)
	e.m.step(ctx, t0.Add(10*time.Minute))
	if e.fb.isRunning() {
		t.Fatal("AP started while connected")
	}
	// Link lost: AP only after 120 s.
	e.dropLink()
	e.m.step(ctx, t0.Add(11*time.Minute))
	e.m.step(ctx, t0.Add(11*time.Minute+119*time.Second))
	if e.fb.isRunning() {
		t.Fatal("too early")
	}
	e.m.step(ctx, t0.Add(13*time.Minute))
	if !e.fb.isRunning() || e.fb.starts[0] != "wlan0/"+apPass || !e.nm.managedOff["wlan0"] || refreshed != 1 {
		t.Fatalf("starts=%v managedOff=%v refreshed=%d", e.fb.starts, e.nm.managedOff, refreshed)
	}
	rs, _ := e.m.Roaming(ctx)
	if rs.Phase != PhaseAP || !rs.FallbackActive || rs.FallbackAddress.String() != "192.0.2.1/24" || rs.FallbackInterface != "wlan0" {
		t.Fatalf("%+v", rs)
	}
	var st stateFile
	raw, _ := e.fs.Get(stateDir + "/wificlient.json")
	_ = json.Unmarshal([]byte(raw), &st)
	if len(st.Unmanaged) != 1 {
		t.Fatal("unmanaged radio not recorded before handing it to hostapd", raw)
	}
	// After the retry interval the AP stops for a client window.
	e.m.step(ctx, t0.Add(18*time.Minute))
	if e.fb.isRunning() || e.nm.managedOff["wlan0"] {
		t.Fatal("probe: AP must be down and radio back with NM")
	}
	if rs, _ := e.m.Roaming(ctx); rs.Phase != PhaseProbe {
		t.Fatal(rs.Phase)
	}
	// No network within the window: AP again.
	e.m.step(ctx, t0.Add(19*time.Minute+time.Second))
	if !e.fb.isRunning() {
		t.Fatal("AP not restarted after client window")
	}
	// Next probe finds a known network: stays client.
	e.m.step(ctx, t0.Add(25*time.Minute))
	if _, err := e.m.Connect(ctx, netplanUUID, Options{}); err != nil {
		t.Fatal(err)
	}
	if p := e.m.Pending(); p != nil {
		// Suspended while pending.
		e.m.step(ctx, t0.Add(40*time.Minute))
		if e.fb.isRunning() {
			t.Fatal("fallback must not act during a pending transaction")
		}
		_, _ = e.m.Confirm(p.ID)
	}
	e.m.step(ctx, t0.Add(41*time.Minute))
	if rs, _ := e.m.Roaming(ctx); rs.Phase != PhaseClient || !rs.Connected || rs.FallbackActive {
		t.Fatalf("%+v", rs)
	}
	// Disabling stops a running AP.
	e.dropLink()
	e.m.step(ctx, t0.Add(50*time.Minute))
	e.m.step(ctx, t0.Add(53*time.Minute))
	if !e.fb.isRunning() {
		t.Fatal("AP expected")
	}
	if _, err := e.m.SetRoaming(ctx, RoamingUpdate{}); err != nil {
		t.Fatal(err)
	}
	if e.fb.isRunning() || e.nm.managedOff["wlan0"] {
		t.Fatal("disable must stop the AP and hand back the radio")
	}
	e.m.step(ctx, t0.Add(60*time.Minute))
	if rs, _ := e.m.Roaming(ctx); rs.Phase != PhaseDisabled {
		t.Fatal(rs.Phase)
	}
}

func TestFallbackConcurrentRadio(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.nm.iwList = strings.Replace(readFixture(t, "iw-list-concurrent.txt"), "phy1", "phy0", 1)
	enableFallback(t, e)
	e.dropLink()
	t0 := e.clk.Now()
	e.m.step(ctx, t0)
	e.m.step(ctx, t0.Add(3*time.Minute))
	if !e.fb.isRunning() || e.fb.starts[0] != "wlan0ap/"+apPass || !e.ran("iw dev wlan0 interface add wlan0ap type __ap") || e.nm.managedOff["wlan0"] {
		t.Fatalf("%v %v", e.fb.starts, e.cmdLines())
	}
	if rs, _ := e.m.Roaming(ctx); !rs.Concurrent {
		t.Fatal("concurrency not reported")
	}
	// No probing: AP keeps running until a client network connects.
	e.m.step(ctx, t0.Add(30*time.Minute))
	if !e.fb.isRunning() {
		t.Fatal("AP stopped without client")
	}
	e.mgmt.Set()
	if _, err := e.m.Connect(ctx, netplanUUID, Options{}); err != nil {
		t.Fatal(err)
	}
	e.m.step(ctx, t0.Add(31*time.Minute))
	if e.fb.isRunning() || !e.ran("iw dev wlan0ap del") {
		t.Fatal("AP must stop and the virtual interface be removed")
	}
	// Virtual interface creation failure is reported.
	e.dropLink()
	e.nm.fail["interface add"] = errors.New("busy")
	e.m.step(ctx, t0.Add(40*time.Minute))
	e.m.step(ctx, t0.Add(43*time.Minute))
	if rs, _ := e.m.Roaming(ctx); !strings.Contains(rs.LastError, "create AP interface") || e.fb.isRunning() {
		t.Fatalf("%+v", rs)
	}
}

func TestFallbackFailures(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	enableFallback(t, e)
	e.dropLink()
	t0 := e.clk.Now()
	e.fb.startErr = errors.New("hostapd failed")
	e.m.step(ctx, t0)
	e.m.step(ctx, t0.Add(3*time.Minute))
	rs, _ := e.m.Roaming(ctx)
	if !strings.Contains(rs.LastError, "hostapd failed") || rs.Phase != PhaseClient || e.nm.managedOff["wlan0"] {
		t.Fatalf("%+v", rs)
	}
	// Passphrase gone: reported, no AP.
	e.fb.startErr = nil
	_ = e.fs.Remove(stateDir + "/wifi-fallback.secret")
	e.m.step(ctx, t0.Add(10*time.Minute))
	if rs, _ := e.m.Roaming(ctx); !strings.Contains(rs.LastError, "passphrase") || e.fb.isRunning() {
		t.Fatalf("%+v", rs)
	}
}

func TestStartReleasesRadiosAfterCrash(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.fs.Set(stateDir+"/wificlient.json", `{"managed":[],"unmanaged_devices":["wlan0","wlan0ap"],"virtual_ap_interfaces":["wlan0ap"]}`)
	e.nm.managedOff["wlan0"] = true
	m := e.newManager()
	m.Start(ctx)
	m.Start(ctx) // idempotent
	if e.nm.managedOff["wlan0"] || !e.ran("iw dev wlan0ap del") {
		t.Fatal(e.cmdLines())
	}
	if len(m.st.Unmanaged) != 0 {
		t.Fatal(m.st.Unmanaged)
	}
	m.Close(ctx)
	m.Close(ctx)
}

func TestMonitorLoopRefreshesSeen(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.nm.scan = readFixture(t, "scan.txt")
	q := e.create("Field", "Field-AP: 5G", nil)
	_ = e.create("Gone", "Gone-Net", nil)
	e.m.Start(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for {
		rs, _ := e.m.Roaming(ctx)
		if rs.LastScan != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("loop did not scan")
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.clk.WaitForWaiters(1)
	e.clk.Advance(tickInterval)
	e.m.Close(ctx)
	rs, _ := e.m.Roaming(ctx)
	byID := map[string]Candidate{}
	for _, c := range rs.Candidates {
		byID[c.ID] = c
	}
	// Field (priority 700) and LabNet (0) are in range: Field would win.
	if rs.WouldWin != q.ID || !byID[q.ID].InRange || byID[q.ID].Signal != 64 || !byID[netplanUUID].InRange || !byID[netplanUUID].Active {
		t.Fatalf("%+v", rs)
	}
	for _, c := range rs.Candidates {
		if c.Name == "Gone" && (c.InRange || c.LastSeen != nil) {
			t.Fatalf("%+v", c)
		}
	}
	if !rs.Connected || rs.ActiveProfile != netplanUUID || rs.Phase != PhaseDisabled {
		t.Fatalf("%+v", rs)
	}
	// Deleting a profile drops its last-seen entry on the next scan.
	if _, err := e.m.Delete(ctx, q.ID, Options{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.Scan(ctx, "", "no"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.m.roam.seen["Field-AP: 5G"]; ok {
		t.Fatal("stale seen entry")
	}
}

func TestRoamingStatusErrors(t *testing.T) {
	e := newEnv(t)
	e.nm.fail["connection show"] = errors.New("x")
	rs, err := e.m.Roaming(context.Background())
	if err != nil || rs.LastError == "" {
		t.Fatal(rs, err)
	}
}

func TestConnectRefusedWhileFallbackHoldsRadio(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	enableFallback(t, e)
	e.dropLink()
	t0 := e.clk.Now()
	e.m.step(ctx, t0)
	e.m.step(ctx, t0.Add(3*time.Minute))
	e.aps.m["wlan0"] = e.fb.APID()
	q := e.create("Depot", "Depot", nil) // saving works while on the fallback AP
	if _, err := e.m.Connect(ctx, q.ID, Options{}); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
}
