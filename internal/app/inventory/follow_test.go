package inventory

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Fake transcripts (documentation identifiers only).
const (
	dcfw02Sub    = "set hostname DC-FW02\r\nDC-FW02 (global) # "
	dcfw02End    = "end\r\nDC-FW02 # "
	bootBanner   = "\r\nReading boot image... 1234567 bytes.\r\nInitializing firewall...\r\n"
	resetLogin   = "FGT60F0000000001 login: "
	fsLoginShell = fsLogin + "admin\r\nPassword: \r\n\r\nS124EF0000000001 # "
)

// pump fires n ticks with short sleeps so queued frames are evaluated.
func (h *harness) pump(n int) {
	for range n {
		h.clk.Tick()
		time.Sleep(3 * time.Millisecond)
	}
}

func (h *harness) typesOf() []string {
	var out []string
	for _, e := range h.ev.list() {
		out = append(out, e.Type)
	}
	return out
}

func (h *harness) eventOf(typ string) (contracts.Event, bool) {
	for _, e := range h.ev.list() {
		if e.Type == typ {
			return e, true
		}
	}
	return contracts.Event{}, false
}

// stabilize feeds fortiStatus, waits for the apply and then enough quiet
// bytes for the full fingerprint to end.
func (h *harness) stabilize(t *testing.T, status string, appliedSerial func() bool) {
	t.Helper()
	h.watch(t, "s1")
	h.br.rx(t, "s1", status)
	h.waitFor(t, "applied", appliedSerial)
	h.br.rx(t, "s1", strings.Repeat("noise line\r\n", 4))
	h.waitFor(t, "stable", func() bool { return h.svc.VendorFor("s1").State == StateStable })
}

// stableAuto auto-creates DC-FW01 on ad-s1 and waits until the full
// fingerprint ended and only prompt tracking remains.
func stableAuto(t *testing.T, mod func(*Options)) (*autoHarness, string) {
	t.Helper()
	a := newAuto(t, func(o *Options) {
		o.StableBytes = 16
		if mod != nil {
			mod(o)
		}
	})
	a.watch(t, "s1")
	a.br.rx(t, "s1", fgShell)
	a.waitFor(t, "device linked", func() bool { return a.lk.deviceOf("ad-s1") != "" })
	devID := a.lk.deviceOf("ad-s1")
	a.br.rx(t, "s1", fgStatus)
	a.waitFor(t, "inventory filled", func() bool { return a.dev.inv(devID).Serial.Value != "" })
	a.br.rx(t, "s1", strings.Repeat("noise line\r\n", 4)+"DC-FW01 # ")
	a.waitFor(t, "stable", func() bool { return a.svc.VendorFor("s1").State == StateStable })
	return a, devID
}

func (a *autoHarness) dev1(t *testing.T, id string) contracts.Device {
	t.Helper()
	d, err := a.dev.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestAutoCreatedDeviceIsMarkedAuto(t *testing.T) {
	a, devID := stableAuto(t, nil)
	if d := a.dev1(t, devID); d.NameSource != contracts.NameSourceAuto || d.Name != "DC-FW01" {
		t.Fatalf("%+v", d)
	}
	if !a.svc.autoLinked(context.Background(), "ad-s1", devID) || a.svc.autoLinked(context.Background(), "ad-s1", "other") {
		t.Fatal("auto-link not recorded")
	}
}

func TestPromptRenameUpdatesHostnameAndAutoDeviceName(t *testing.T) {
	a, devID := stableAuto(t, nil)
	// One differing prompt (a sub-mode) is not enough.
	a.br.rx(t, "s1", dcfw02Sub)
	a.pump(8)
	if a.dev.inv(devID).Hostname.Value != "DC-FW01" || a.dev1(t, devID).Name != "DC-FW01" {
		t.Fatal("changed after a single prompt")
	}
	a.br.rx(t, "s1", dcfw02End)
	a.waitFor(t, "renamed", func() bool { return a.dev1(t, devID).Name == "DC-FW02" })
	d := a.dev1(t, devID)
	if d.Inventory.Hostname.Value != "DC-FW02" || d.Inventory.Hostname.Source != "fingerprint" || d.NameSource != contracts.NameSourceAuto {
		t.Fatalf("%+v", d)
	}
	vi := a.svc.VendorFor("s1")
	if vi.Hostname != "DC-FW02" || vi.DeviceID != devID || vi.LastSeen.IsZero() {
		t.Fatalf("%+v", vi)
	}
	hc, ok := a.eventOf(EventHostnameChanged)
	if !ok || hc.Data["from"] != "DC-FW01" || hc.Data["to"] != "DC-FW02" || hc.DeviceID != devID {
		t.Fatalf("hostname event %+v", hc)
	}
	dr, ok := a.eventOf(EventDeviceRenamed)
	if !ok || dr.Data["from"] != "DC-FW01" || dr.Data["to"] != "DC-FW02" {
		t.Fatalf("rename event %+v", dr)
	}
	// The same prompt again changes nothing more.
	n := len(a.ev.list())
	a.br.rx(t, "s1", "\r\nDC-FW02 # ")
	a.pump(6)
	if len(a.ev.list()) != n {
		t.Fatal("repeated prompt emitted events")
	}
}

func TestTransientPromptDoesNotChangeHostname(t *testing.T) {
	a, devID := stableAuto(t, nil)
	a.br.rx(t, "s1", "\r\nOTHER-1 # ")
	a.pump(6)
	a.br.rx(t, "s1", "\r\nDC-FW01 # ") // back to the known name: candidate reset
	a.pump(6)
	a.br.rx(t, "s1", "\r\nOTHER-1 # ")
	a.pump(6)
	if a.dev.inv(devID).Hostname.Value != "DC-FW01" {
		t.Fatal("non-consecutive prompts changed the hostname")
	}
	// Typing after the prompt is not a new prompt.
	a.br.rx(t, "s1", "get sys")
	a.pump(6)
	if a.dev.inv(devID).Hostname.Value != "DC-FW01" {
		t.Fatal("typing counted as prompt")
	}
}

func TestUserNamedDeviceKeepsNameButHostnameFollows(t *testing.T) {
	a, devID := stableAuto(t, nil)
	d := a.dev1(t, devID)
	d.Name, d.NameSource = "Core firewall", contracts.NameSourceUser
	if _, err := a.dev.Update(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	a.br.rx(t, "s1", dcfw02Sub+dcfw02End)
	a.pump(3)
	a.br.rx(t, "s1", "\r\nDC-FW02 # ")
	a.waitFor(t, "hostname", func() bool { return a.dev.inv(devID).Hostname.Value == "DC-FW02" })
	if got := a.dev1(t, devID); got.Name != "Core firewall" {
		t.Fatalf("user name changed: %+v", got)
	}
	if _, ok := a.eventOf(EventDeviceRenamed); ok {
		t.Fatal("rename event for a user-named device")
	}
	if vi := a.svc.VendorFor("s1"); vi.Hostname != "DC-FW02" {
		t.Fatalf("%+v", vi)
	}
}

func TestRenameDedupesTakenName(t *testing.T) {
	a, devID := stableAuto(t, nil)
	if err := a.dev.Create(context.Background(), &contracts.Device{Name: "DC-FW02"}); err != nil {
		t.Fatal(err)
	}
	a.br.rx(t, "s1", "\r\nDC-FW02 # ")
	a.pump(3)
	a.br.rx(t, "s1", "\r\nDC-FW02 # ")
	a.waitFor(t, "renamed", func() bool { return a.dev1(t, devID).Name != "DC-FW01" })
	if got := a.dev1(t, devID).Name; got != "DC-FW02 (CONSOLE-01)" {
		t.Fatalf("name %q", got)
	}
}

func TestRenameUpdateErrorKeepsName(t *testing.T) {
	a, devID := stableAuto(t, nil)
	a.dev.mu.Lock()
	a.dev.updateErr = errors.New("boom")
	a.dev.mu.Unlock()
	a.br.rx(t, "s1", "\r\nDC-FW02 # ")
	a.pump(3)
	a.br.rx(t, "s1", "\r\nDC-FW02 # ")
	a.waitFor(t, "hostname", func() bool { return a.dev.inv(devID).Hostname.Value == "DC-FW02" })
	a.pump(3)
	if a.dev1(t, devID).Name != "DC-FW01" {
		t.Fatal("renamed despite the store error")
	}
	if _, ok := a.eventOf(EventDeviceRenamed); ok {
		t.Fatal("rename event despite the store error")
	}
}

func TestLockedOrManualHostnameIgnoresPrompts(t *testing.T) {
	for name, f := range map[string]contracts.InventoryField{
		"manual": {Value: "MY-NAME", Source: "manual"},
		"locked": {Value: "MY-NAME", Source: "fingerprint", Locked: true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, func(o *Options) { o.StableBytes = 16 })
			h.dev.setInv("dev1", contracts.DeviceInventory{Hostname: f})
			h.stabilize(t, fortiStatus, func() bool { return h.dev.inv("dev1").Model.Value != "" })
			h.br.rx(t, "s1", "\r\nFGT-LAB-B # ")
			h.pump(3)
			h.br.rx(t, "s1", "\r\nFGT-LAB-B # ")
			h.pump(6)
			if got := h.dev.inv("dev1").Hostname; got.Value != "MY-NAME" {
				t.Fatalf("overwritten: %+v", got)
			}
			if _, ok := h.eventOf(EventHostnameChanged); ok {
				t.Fatal("event for ignored hostname")
			}
		})
	}
}

func TestApplyHostnameStoreErrors(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.StableBytes = 16 })
	h.stabilize(t, fortiStatus, func() bool { return h.dev.inv("dev1").Model.Value != "" })
	w := h.svc.watcher("s1")
	h.dev.mu.Lock()
	h.dev.applyErr = errors.New("boom")
	h.dev.mu.Unlock()
	w.applyHostname(context.Background(), "FGT-LAB-B")
	h.dev.mu.Lock()
	h.dev.applyErr, h.dev.getErr = nil, errors.New("boom")
	h.dev.mu.Unlock()
	w.applyHostname(context.Background(), "FGT-LAB-B")
	if h.dev.inv("dev1").Hostname.Value != "FGT-LAB-A" || len(h.typesOf()) != 1 {
		t.Fatalf("changed on error: %v", h.typesOf())
	}
}

func TestDevicelessHostnameFollowsPrompt(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.StableBytes = 16 })
	h.res.set("s1", "", "ad-s1")
	h.stabilize(t, fgStatus, func() bool {
		return h.svc.VendorFor("s1").Source == SourceFingerprint && h.svc.IdentifiedFor(context.Background(), "ad-s1").Serial != ""
	})
	h.br.rx(t, "s1", "\r\nDC-FW02 # ")
	h.pump(3)
	h.br.rx(t, "s1", "\r\nDC-FW02 # ")
	h.waitFor(t, "hostname", func() bool { return h.svc.VendorFor("s1").Hostname == "DC-FW02" })
	if id := h.svc.IdentifiedFor(context.Background(), "ad-s1"); id.Hostname != "DC-FW02" || id.Vendor != "fortinet" {
		t.Fatalf("%+v", id)
	}
	if ev, ok := h.eventOf(EventHostnameChanged); !ok || ev.DeviceID != "" || ev.Data["to"] != "DC-FW02" {
		t.Fatalf("%+v", ev)
	}
}

func TestFactoryResetRefingerprintsAndRenamesAutoDevice(t *testing.T) {
	a, devID := stableAuto(t, nil)
	a.br.rx(t, "s1", bootBanner)
	a.waitFor(t, "re-armed", func() bool { return a.svc.VendorFor("s1").State == StateWatching })
	a.br.rx(t, "s1", resetLogin)
	a.waitFor(t, "serial hostname", func() bool { return a.dev1(t, devID).Name == "FGT60F0000000001" })
	d := a.dev1(t, devID)
	if d.Inventory.Hostname.Value != "FGT60F0000000001" || d.Inventory.Serial.Value != "FGT60F0000000001" {
		t.Fatalf("%+v", d)
	}
	if a.lk.deviceOf("ad-s1") != devID || len(a.dev.createdIDs()) != 1 {
		t.Fatal("same unit must keep its device")
	}
	for _, typ := range []string{EventHostnameChanged, EventDeviceRenamed} {
		if _, ok := a.eventOf(typ); !ok {
			t.Fatalf("missing %s in %v", typ, a.typesOf())
		}
	}
	if _, ok := a.eventOf(EventDeviceMismatch); ok {
		t.Fatal("same serial reported as mismatch")
	}
}

func TestDifferentEquipmentUnlinksAutoDeviceAndCreatesNew(t *testing.T) {
	a, oldID := stableAuto(t, nil)
	a.br.rx(t, "s1", bootBanner)
	a.waitFor(t, "re-armed", func() bool { return a.svc.VendorFor("s1").State == StateWatching })
	a.br.rx(t, "s1", fsLoginShell+"get system status\r\n"+fsStatus)
	a.waitFor(t, "new device", func() bool { id := a.lk.deviceOf("ad-s1"); return id != "" && id != oldID })
	newID := a.lk.deviceOf("ad-s1")
	nd := a.dev1(t, newID)
	if nd.Name != "S124EF0000000001" || nd.NameSource != contracts.NameSourceAuto {
		t.Fatalf("new device %+v", nd)
	}
	a.waitFor(t, "new inventory", func() bool { return a.dev.inv(newID).Serial.Value == "S124EF0000000001" })
	od := a.dev1(t, oldID)
	if od.Name != "DC-FW01" || od.Inventory.Serial.Value != "FGT60F0000000001" {
		t.Fatalf("old device overwritten: %+v", od)
	}
	ev, ok := a.eventOf(EventDeviceMismatch)
	if !ok || ev.Data["action"] != "unlinked" || ev.Data["serial"] != "S124EF0000000001" || ev.DeviceID != oldID {
		t.Fatalf("%+v", ev)
	}
	if !a.svc.autoLinked(context.Background(), "ad-s1", newID) {
		t.Fatal("new link not recorded as automatic")
	}
}

func TestMismatchOnUserLinkOnlyWarns(t *testing.T) {
	a, devID := stableAuto(t, nil)
	// The user relinks: the stored auto-link no longer matches.
	if err := a.svc.o.Settings.Set(context.Background(), autolinkKey("ad-s1"), autoLinkRec{DeviceID: "someone-else"}); err != nil {
		t.Fatal(err)
	}
	a.br.rx(t, "s1", bootBanner)
	a.waitFor(t, "re-armed", func() bool { return a.svc.VendorFor("s1").State == StateWatching })
	a.br.rx(t, "s1", fsLoginShell+"get system status\r\n"+fsStatus)
	a.waitFor(t, "warning", func() bool { _, ok := a.eventOf(EventDeviceMismatch); return ok })
	a.waitFor(t, "fields updated", func() bool { return a.dev.inv(devID).Serial.Value == "S124EF0000000001" })
	ev, _ := a.eventOf(EventDeviceMismatch)
	if ev.Severity != "warning" || ev.Data["action"] != "kept" {
		t.Fatalf("%+v", ev)
	}
	if a.lk.deviceOf("ad-s1") != devID || len(a.dev.createdIDs()) != 1 {
		t.Fatal("link changed")
	}
	// Only one warning per foreign serial.
	a.pump(5)
	n := 0
	for _, e := range a.ev.list() {
		if e.Type == EventDeviceMismatch {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d warnings", n)
	}
}

func TestMismatchWithAutoCreateOffOnlyWarns(t *testing.T) {
	a, devID := stableAuto(t, nil)
	if err := a.svc.SetAutoCreateDevices(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	a.br.rx(t, "s1", bootBanner)
	a.waitFor(t, "re-armed", func() bool { return a.svc.VendorFor("s1").State == StateWatching })
	a.br.rx(t, "s1", fsLoginShell+"get system status\r\n"+fsStatus)
	a.waitFor(t, "warning", func() bool { _, ok := a.eventOf(EventDeviceMismatch); return ok })
	if a.lk.deviceOf("ad-s1") != devID {
		t.Fatal("unlinked although auto-create is off")
	}
}

func TestMismatchLockedSerialAndUnlinkError(t *testing.T) {
	a, devID := stableAuto(t, nil)
	w := a.svc.watcher("s1")
	res := vendorResult("fortinet", 0.9, "X")
	res.Fields[vendor.FieldSerial] = vendor.FieldValue{Value: "FGT60F9999999999"}
	ctx := context.Background()

	// Same or missing serial: no mismatch.
	same := vendorResult("fortinet", 0.9, "X")
	same.Fields[vendor.FieldSerial] = vendor.FieldValue{Value: "FGT60F0000000001"}
	if w.handleMismatch(ctx, same) || w.handleMismatch(ctx, vendorResult("fortinet", 0.9, "X")) {
		t.Fatal("false mismatch")
	}
	// A failing unlink keeps the link and emits nothing.
	a.lk.mu.Lock()
	a.lk.linkErr = errors.New("boom")
	a.lk.mu.Unlock()
	if w.handleMismatch(ctx, res) || a.lk.deviceOf("ad-s1") != devID {
		t.Fatal("unlink error not handled")
	}
	if _, ok := a.eventOf(EventDeviceMismatch); ok {
		t.Fatal("event despite failed unlink")
	}
	a.lk.mu.Lock()
	a.lk.linkErr = nil
	a.lk.mu.Unlock()
	// A locked serial is never treated as replaceable equipment.
	inv := a.dev.inv(devID)
	inv.Serial.Locked = true
	a.dev.setInv(devID, inv)
	if w.handleMismatch(ctx, res) || a.lk.deviceOf("ad-s1") != devID {
		t.Fatal("locked serial unlinked")
	}
	if ev, ok := a.eventOf(EventDeviceMismatch); !ok || ev.Severity != "warning" {
		t.Fatalf("%+v", ev)
	}
	// Unknown device: nothing to compare.
	a.dev.mu.Lock()
	a.dev.getErr = errors.New("boom")
	a.dev.mu.Unlock()
	if w.handleMismatch(ctx, res) {
		t.Fatal("mismatch without a readable device")
	}
}

func TestDeviceBackRearms(t *testing.T) {
	a, _ := stableAuto(t, nil)
	sub := a.br.sub("s1")
	sub.ch <- contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvDeviceBack}}
	a.waitFor(t, "re-armed", func() bool { return a.svc.VendorFor("s1").State == StateWatching })
}

func TestForeignPromptShapeRearms(t *testing.T) {
	a, _ := stableAuto(t, nil)
	for range 3 {
		a.br.rx(t, "s1", "\r\nSW-LAB-A#")
		a.pump(4)
	}
	a.waitFor(t, "re-armed", func() bool { return a.svc.VendorFor("s1").State == StateWatching })
}

func TestLoginEdgeRearmsWithCooldown(t *testing.T) {
	a, _ := stableAuto(t, func(o *Options) { o.RearmCooldown = time.Minute })
	a.br.rx(t, "s1", "\r\nlogout\r\n"+fgLogin)
	a.waitFor(t, "re-armed", func() bool { return a.svc.VendorFor("s1").State == StateWatching })
	// The carried login prompt is evidence again: back to tracking after enough quiet bytes.
	a.br.rx(t, "s1", fgShell+fgStatus)
	a.pump(4)
	a.br.rx(t, "s1", strings.Repeat("noise line\r\n", 4)+"DC-FW01 # ")
	a.waitFor(t, "stable again", func() bool { return a.svc.VendorFor("s1").State == StateStable })
	// A second login inside the cooldown does not re-arm.
	a.br.rx(t, "s1", "\r\n"+fgLogin)
	a.pump(8)
	if st := a.svc.VendorFor("s1").State; st != StateStable {
		t.Fatalf("re-armed inside the cooldown: %s", st)
	}
	// After the cooldown a fresh login edge does (the shell prompt resets the edge).
	a.clk.mu.Lock()
	a.clk.now = a.clk.now.Add(2 * time.Minute)
	a.clk.mu.Unlock()
	a.br.rx(t, "s1", "\r\nDC-FW01 # ")
	a.pump(4)
	a.br.rx(t, "s1", "\r\n"+fgLogin)
	a.waitFor(t, "re-armed after cooldown", func() bool { return a.svc.VendorFor("s1").State == StateWatching })
}

func TestExhaustedAlsoTracksPrompts(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.MaxBytes = 200 })
	h.watch(t, "s1")
	h.br.rx(t, "s1", fortiStatus+strings.Repeat("x", 300)+"\r\nFGT-LAB-A # ")
	h.waitFor(t, "exhausted", func() bool { return h.svc.VendorFor("s1").State == StateExhausted })
	h.br.rx(t, "s1", "\r\nFGT-LAB-B # ")
	h.pump(3)
	h.br.rx(t, "s1", "\r\nFGT-LAB-B # ")
	h.waitFor(t, "hostname", func() bool { return h.dev.inv("dev1").Hostname.Value == "FGT-LAB-B" })
	// dev1 was not auto-created (empty name source): the name stays.
	if d, _ := h.dev.Get(context.Background(), "dev1"); d.Name != "FGT-LAB-A" {
		t.Fatalf("%+v", d)
	}
}
