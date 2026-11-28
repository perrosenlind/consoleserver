package inventory

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Fake login transcripts (documentation identifiers only).
const (
	fgLogin   = "\r\nDC-FW01 login: "
	fgShell   = "DC-FW01 login: admin\r\nPassword: \r\n\r\nDC-FW01 # "
	fgStatus  = "DC-FW01 # get system status\r\nVersion: FortiGate-60F v7.4.3,build2573,240201 (GA.F)\r\nSerial-Number: FGT60F0000000001\r\nHostname: DC-FW01\r\nCurrent HA mode: standalone\r\nDC-FW01 # "
	fsLogin   = "\r\nS124EF0000000001 login: "
	fsStatus  = "S124EF0000000001 # get system status\r\nVersion: FortiSwitch-124F-FPOE v7.2.5,build0453,230718 (GA)\r\nSerial-Number: S124EF0000000001\r\nHostname: S124EF0000000001\r\nS124EF0000000001 # "
	fgSerial1 = "FGT60F0000000001 login: "
)

func vendorResult(v string, conf float64, host string) vendor.FingerprintResult {
	r := vendor.FingerprintResult{Vendor: v, Confidence: conf}
	if host != "" {
		r.Fields = map[string]vendor.FieldValue{vendor.FieldHostname: {Value: host}}
	}
	return r
}

// ---- fakes ----

func (f *fakeDevices) Create(_ context.Context, dv *contracts.Device) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.createErr != nil {
		return f.createErr
	}
	for _, d := range f.m {
		if d.Name == dv.Name {
			return contracts.Errf(contracts.ErrConflict, "duplicate name")
		}
	}
	f.seq++
	dv.ID = "auto-" + string(rune('a'+f.seq))
	f.m[dv.ID] = *dv
	f.created = append(f.created, dv.ID)
	return nil
}

func (f *fakeDevices) GetByName(_ context.Context, name string) (contracts.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, d := range f.m {
		if d.Name == name {
			return d, nil
		}
	}
	return contracts.Device{}, contracts.Errf(contracts.ErrNotFound, "device")
}

func (f *fakeDevices) FindBySerial(_ context.Context, serial string) (contracts.Device, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.findErr != nil {
		return contracts.Device{}, false, f.findErr
	}
	for _, d := range f.m {
		if d.Inventory.Serial.Value == serial {
			return d, true, nil
		}
	}
	return contracts.Device{}, false, nil
}

func (f *fakeDevices) createdIDs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.created...)
}

type fakeLinker struct {
	mu      sync.Mutex
	m       map[string]contracts.Adapter
	res     *fakeResolver
	getErr  error
	listErr error
	linkErr error
	links   []string
}

func (l *fakeLinker) Get(_ context.Context, id string) (contracts.Adapter, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.getErr != nil {
		return contracts.Adapter{}, l.getErr
	}
	a, ok := l.m[id]
	if !ok {
		return a, contracts.Errf(contracts.ErrNotFound, "adapter")
	}
	return a, nil
}

func (l *fakeLinker) List(context.Context) ([]contracts.Adapter, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.listErr != nil {
		return nil, l.listErr
	}
	var out []contracts.Adapter
	for _, a := range l.m {
		out = append(out, a)
	}
	return out, nil
}

func (l *fakeLinker) LinkDevice(_ context.Context, adID, devID string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.linkErr != nil {
		return l.linkErr
	}
	a := l.m[adID]
	a.DeviceID = devID
	l.m[adID] = a
	l.links = append(l.links, adID+"="+devID)
	l.res.set(strings.TrimPrefix(adID, "ad-"), devID, adID)
	return nil
}

func (l *fakeLinker) deviceOf(adID string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.m[adID].DeviceID
}

type autoHarness struct {
	*harness
	lk *fakeLinker
}

// newAuto builds a harness whose sessions s1, s2 have adapters without devices.
func newAuto(t *testing.T, mod func(*Options)) *autoHarness {
	t.Helper()
	h := newHarness(t, func(o *Options) {
		if mod != nil {
			mod(o)
		}
	})
	lk := &fakeLinker{res: h.res, m: map[string]contracts.Adapter{
		"ad-s1": {ID: "ad-s1", Name: "CONSOLE-01", State: contracts.AdapterPresent},
		"ad-s2": {ID: "ad-s2", Name: "CONSOLE-02", State: contracts.AdapterPresent},
	}}
	h.svc.o.Catalog, h.svc.o.Adapters = h.dev, lk
	h.br.sessions["s2"] = serialSession("s2")
	h.res.set("s1", "", "ad-s1")
	h.res.set("s2", "", "ad-s2")
	return &autoHarness{harness: h, lk: lk}
}

func (a *autoHarness) types() []string {
	var out []string
	for _, e := range a.ev.list() {
		out = append(out, e.Type)
	}
	return out
}

func hasType(types []string, t string) bool {
	for _, x := range types {
		if x == t {
			return true
		}
	}
	return false
}

// ---- tests ----

func TestDevicelessSessionIsIdentifiedAndPersisted(t *testing.T) {
	h := newHarness(t, nil)
	h.res.set("s1", "", "ad-s1")
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgShell+"get system status\r\n"+fgStatus)
	h.waitFor(t, "identified", func() bool { return h.svc.VendorFor("s1").Source == SourceFingerprint })
	vi := h.svc.VendorFor("s1")
	if vi.Vendor != "fortinet" || vi.Platform != "fortigate" || vi.Hostname != "DC-FW01" || vi.DeviceID != "" || vi.Confidence < 0.9 {
		t.Fatalf("%+v", vi)
	}
	// Persisted per adapter, so an unwatched lookup still answers.
	id := h.svc.IdentifiedFor(context.Background(), "ad-s1")
	if id.Vendor != "fortinet" || id.Hostname != "DC-FW01" || id.Serial != "FGT60F0000000001" || id.Model != "FortiGate-60F" ||
		id.Version != "7.4.3" || id.HARole != "standalone" || id.Platform != "fortigate" {
		t.Fatalf("%+v", id)
	}
	h.svc.Unwatch("s1")
	got, err := h.svc.VendorForContext(context.Background(), "s1")
	if err != nil || got.Vendor != "fortinet" || got.Platform != "fortigate" || got.Hostname != "DC-FW01" || got.Source != SourceInventory || got.Confidence < 0.9 {
		t.Fatalf("%+v %v", got, err)
	}
	// A fresh watcher starts from the persisted result before any RX arrives.
	h.watch(t, "s1")
	if vi := h.svc.VendorFor("s1"); vi.Vendor != "fortinet" || vi.Hostname != "DC-FW01" {
		t.Fatalf("restored %+v", vi)
	}
	if len(h.ev.list()) != 0 {
		t.Fatal("no device, no inventory events expected")
	}
}

func TestStatusStoreErrorOnPersistIsLogged(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.Settings = errSettings{} })
	h.res.set("s1", "", "ad-s1")
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgStatus)
	h.waitFor(t, "live", func() bool { return h.svc.VendorFor("s1").Source == SourceFingerprint })
	if _, ok := h.svc.loadIdentified(context.Background(), "ad-s1"); ok {
		t.Fatal("unexpected persisted value")
	}
}

func TestAutoCreateFortiGateAfterLoginStatus(t *testing.T) {
	h := newAuto(t, nil)
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgShell)
	h.waitFor(t, "device linked", func() bool { return h.lk.deviceOf("ad-s1") != "" })
	devID := h.lk.deviceOf("ad-s1")
	d, _ := h.dev.Get(context.Background(), devID)
	if d.Name != "DC-FW01" {
		t.Fatalf("device %+v", d)
	}
	h.br.rx(t, "s1", fgStatus)
	h.waitFor(t, "inventory filled", func() bool { return h.dev.inv(devID).Serial.Value != "" })
	inv := h.dev.inv(devID)
	if inv.Vendor.Value != "fortinet" || inv.Platform.Value != "fortigate" || inv.Hostname.Value != "DC-FW01" ||
		inv.Serial.Value != "FGT60F0000000001" || inv.Vendor.Source != "fingerprint" {
		t.Fatalf("%+v", inv)
	}
	ty := h.types()
	if !hasType(ty, EventDeviceCreated) || !hasType(ty, EventDeviceLinked) || !hasType(ty, EventUpdated) {
		t.Fatalf("events %v", ty)
	}
	for _, e := range h.ev.list() {
		if (e.Type == EventDeviceCreated || e.Type == EventDeviceLinked) && (e.DeviceID != devID || e.AdapterID != "ad-s1" || e.SessionID != "s1") {
			t.Fatalf("event %+v", e)
		}
	}
	if vi := h.svc.VendorFor("s1"); vi.DeviceID != devID || vi.Hostname != "DC-FW01" {
		t.Fatalf("%+v", vi)
	}
	// Reconcile sees the new link without restarting the watcher.
	n := h.br.subCount("s1")
	h.svc.Reconcile(context.Background())
	if h.br.subCount("s1") != n || len(h.dev.createdIDs()) != 1 {
		t.Fatal("restarted or recreated")
	}
}

func TestAutoCreateFortiSwitchFromSerialHostnameLoginPrompt(t *testing.T) {
	h := newAuto(t, nil)
	h.watch(t, "s2")
	h.br.rx(t, "s2", fsLogin)
	h.waitFor(t, "device linked", func() bool { return h.lk.deviceOf("ad-s2") != "" })
	d, _ := h.dev.Get(context.Background(), h.lk.deviceOf("ad-s2"))
	if d.Name != "S124EF0000000001" {
		t.Fatalf("%+v", d)
	}
	h.waitFor(t, "platform", func() bool { return h.dev.inv(d.ID).Platform.Value == "fortiswitch" })
	h.br.rx(t, "s2", fsStatus)
	h.waitFor(t, "model", func() bool { return h.dev.inv(d.ID).Model.Value == "FortiSwitch-124F-FPOE" })
	if inv := h.dev.inv(d.ID); inv.Serial.Value != "S124EF0000000001" || inv.Version.Value != "7.2.5" {
		t.Fatalf("%+v", inv)
	}
}

func TestBareCustomLoginPromptIsNotConfident(t *testing.T) {
	h := newAuto(t, nil)
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgLogin)
	h.waitFor(t, "evaluated", func() bool { return h.svc.watcher("s1").result().Vendor != "" })
	if vi := h.svc.VendorFor("s1"); vi.Source != SourceNone || len(h.dev.createdIDs()) != 0 || h.lk.deviceOf("ad-s1") != "" {
		t.Fatalf("%+v", vi)
	}
	// Login prompt plus the post-login prompt crosses the threshold.
	h.br.rx(t, "s1", "admin\r\nPassword: \r\n\r\nDC-FW01 # ")
	h.waitFor(t, "linked", func() bool { return h.lk.deviceOf("ad-s1") != "" })
}

func TestAutoCreateDisabled(t *testing.T) {
	h := newAuto(t, nil)
	if !h.svc.AutoCreateDevices(context.Background()) {
		t.Fatal("default must be on")
	}
	if err := h.svc.SetAutoCreateDevices(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgStatus)
	h.waitFor(t, "identified", func() bool { return h.svc.VendorFor("s1").Source == SourceFingerprint })
	if len(h.dev.createdIDs()) != 0 || h.lk.deviceOf("ad-s1") != "" {
		t.Fatal("device created while disabled")
	}
	if h.svc.IdentifiedFor(context.Background(), "ad-s1").Vendor != "fortinet" {
		t.Fatal("identification must still be persisted")
	}
}

func TestAutoLinkRespectsAdapterOptOut(t *testing.T) {
	h := newAuto(t, nil)
	if err := h.svc.SetAdapterSettings(context.Background(), "ad-s1", DeviceSettings{NoAutoLink: true}); err != nil {
		t.Fatal(err)
	}
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgStatus)
	h.waitFor(t, "identified", func() bool { return h.svc.VendorFor("s1").Source == SourceFingerprint })
	if len(h.dev.createdIDs()) != 0 {
		t.Fatal("opted-out adapter got a device")
	}
}

func TestUserLinkedDeviceNeverOverridden(t *testing.T) {
	h := newAuto(t, nil)
	// The user links dev1 after the watcher started (resolver still says none).
	h.watch(t, "s1")
	h.lk.mu.Lock()
	a := h.lk.m["ad-s1"]
	a.DeviceID = "dev1"
	h.lk.m["ad-s1"] = a
	h.lk.mu.Unlock()
	h.br.rx(t, "s1", fgStatus)
	h.waitFor(t, "filled", func() bool { return h.dev.inv("dev1").Serial.Value != "" })
	if len(h.dev.createdIDs()) != 0 || len(h.lk.links) != 0 || h.lk.deviceOf("ad-s1") != "dev1" {
		t.Fatalf("created %v links %v", h.dev.createdIDs(), h.lk.links)
	}
	if h.svc.VendorFor("s1").DeviceID != "dev1" {
		t.Fatal("watcher not relinked")
	}
}

func TestUserLinkRelinksInPlaceKeepingEvidence(t *testing.T) {
	h := newAuto(t, nil)
	h.svc.o.Catalog = nil
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgStatus)
	h.waitFor(t, "live", func() bool { return h.svc.VendorFor("s1").Source == SourceFingerprint })
	h.res.set("s1", "dev1", "ad-s1")
	h.svc.Reconcile(context.Background())
	if h.br.subCount("s1") != 1 || h.svc.VendorFor("s1").DeviceID != "dev1" || h.svc.VendorFor("s1").Vendor != "fortinet" {
		t.Fatalf("%+v subs %d", h.svc.VendorFor("s1"), h.br.subCount("s1"))
	}
	// Linking to a device that does not exist reports the error.
	h.res.set("s1", "ghost", "ad-s1")
	if _, err := h.svc.Watch(context.Background(), serialSession("s1")); err == nil {
		t.Fatal("expected not found")
	}
	// Unlinking keeps the watcher and its evidence.
	h2 := newAuto(t, nil)
	h2.svc.o.Catalog = nil
	h2.res.set("s1", "dev1", "ad-s1")
	h2.watch(t, "s1")
	h2.res.set("s1", "", "ad-s1")
	h2.svc.Reconcile(context.Background())
	if h2.svc.VendorFor("s1").DeviceID != "" || h2.br.subCount("s1") != 1 {
		t.Fatalf("%+v", h2.svc.VendorFor("s1"))
	}
}

func TestDedupeReusesDeviceBySerial(t *testing.T) {
	h := newAuto(t, nil)
	h.dev.mu.Lock()
	h.dev.m["old"] = contracts.Device{ID: "old", Name: "renamed-by-user",
		Inventory: contracts.DeviceInventory{Serial: contracts.InventoryField{Value: "FGT60F0000000001", Source: "manual"}}}
	h.dev.mu.Unlock()
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgStatus)
	h.waitFor(t, "linked", func() bool { return h.lk.deviceOf("ad-s1") != "" })
	if h.lk.deviceOf("ad-s1") != "old" || len(h.dev.createdIDs()) != 0 {
		t.Fatalf("linked %s created %v", h.lk.deviceOf("ad-s1"), h.dev.createdIDs())
	}
	if hasType(h.types(), EventDeviceCreated) || !hasType(h.types(), EventDeviceLinked) {
		t.Fatalf("events %v", h.types())
	}
	h.waitFor(t, "fill", func() bool { return h.dev.inv("old").Model.Value != "" })
	if h.dev.inv("old").Serial.Source != "manual" && h.dev.inv("old").Serial.Source != "fingerprint" {
		t.Fatal("serial source lost")
	}
}

func TestDedupeReusesDeviceByName(t *testing.T) {
	h := newAuto(t, nil)
	h.dev.mu.Lock()
	h.dev.m["named"] = contracts.Device{ID: "named", Name: "DC-FW01"}
	h.dev.mu.Unlock()
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgStatus)
	h.waitFor(t, "linked", func() bool { return h.lk.deviceOf("ad-s1") != "" })
	if h.lk.deviceOf("ad-s1") != "named" || len(h.dev.createdIDs()) != 0 {
		t.Fatalf("linked %s", h.lk.deviceOf("ad-s1"))
	}
}

func TestLockedFieldsSurviveAutoLink(t *testing.T) {
	h := newAuto(t, nil)
	h.dev.mu.Lock()
	h.dev.m["named"] = contracts.Device{ID: "named", Name: "DC-FW01", Inventory: contracts.DeviceInventory{
		Model: contracts.InventoryField{Value: "custom-model", Source: "manual", Locked: true}}}
	h.dev.mu.Unlock()
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgStatus)
	h.waitFor(t, "filled", func() bool { return h.dev.inv("named").Serial.Value != "" })
	if inv := h.dev.inv("named"); inv.Model.Value != "custom-model" || !inv.Model.Locked {
		t.Fatalf("%+v", inv.Model)
	}
}

func TestDoesNotStealDeviceOfOtherPresentAdapter(t *testing.T) {
	h := newAuto(t, nil)
	// s2's adapter already uses the device named DC-FW01 (same name, other serial unknown).
	h.dev.mu.Lock()
	h.dev.m["fw"] = contracts.Device{ID: "fw", Name: "DC-FW01"}
	h.dev.mu.Unlock()
	h.lk.mu.Lock()
	a := h.lk.m["ad-s2"]
	a.DeviceID = "fw"
	h.lk.m["ad-s2"] = a
	h.lk.mu.Unlock()
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgStatus)
	h.waitFor(t, "linked", func() bool { return h.lk.deviceOf("ad-s1") != "" })
	got := h.lk.deviceOf("ad-s1")
	d, _ := h.dev.Get(context.Background(), got)
	if got == "fw" || d.Name != "DC-FW01 (CONSOLE-01)" || h.lk.deviceOf("ad-s2") != "fw" {
		t.Fatalf("linked %s %q", got, d.Name)
	}
}

func TestSerialOwnedByOtherPresentAdapterSkips(t *testing.T) {
	h := newAuto(t, nil)
	h.dev.mu.Lock()
	h.dev.m["fw"] = contracts.Device{ID: "fw", Name: "x", Inventory: contracts.DeviceInventory{Serial: contracts.InventoryField{Value: "FGT60F0000000001"}}}
	h.dev.mu.Unlock()
	h.lk.mu.Lock()
	a := h.lk.m["ad-s2"]
	a.DeviceID = "fw"
	h.lk.m["ad-s2"] = a
	h.lk.mu.Unlock()
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgStatus)
	h.waitFor(t, "identified", func() bool { return h.svc.VendorFor("s1").Source == SourceFingerprint })
	if h.lk.deviceOf("ad-s1") != "" || len(h.dev.createdIDs()) != 0 {
		t.Fatal("must not link a device that another present adapter uses")
	}
}

func TestAbsentAdapterDeviceIsReused(t *testing.T) {
	h := newAuto(t, nil)
	h.dev.mu.Lock()
	h.dev.m["fw"] = contracts.Device{ID: "fw", Name: "DC-FW01"}
	h.dev.mu.Unlock()
	h.lk.mu.Lock()
	a := h.lk.m["ad-s2"]
	a.DeviceID, a.State = "fw", contracts.AdapterAbsent
	h.lk.m["ad-s2"] = a
	h.lk.mu.Unlock()
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgStatus)
	h.waitFor(t, "linked", func() bool { return h.lk.deviceOf("ad-s1") != "" })
	if h.lk.deviceOf("ad-s1") != "fw" {
		t.Fatalf("linked %s", h.lk.deviceOf("ad-s1"))
	}
}

func TestSameNameDifferentSerialCreatesSecondDevice(t *testing.T) {
	h := newAuto(t, nil)
	h.dev.mu.Lock()
	h.dev.m["a"] = contracts.Device{ID: "a", Name: "DC-FW01", Inventory: contracts.DeviceInventory{Serial: contracts.InventoryField{Value: "FGT60F0000000009"}}}
	h.dev.mu.Unlock()
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgStatus)
	h.waitFor(t, "linked", func() bool { return h.lk.deviceOf("ad-s1") != "" })
	d, _ := h.dev.Get(context.Background(), h.lk.deviceOf("ad-s1"))
	if d.ID == "a" || !strings.HasPrefix(d.Name, "DC-FW01 (") {
		t.Fatalf("%+v", d)
	}
}

func TestAutoLinkFailurePaths(t *testing.T) {
	mods := map[string]func(*autoHarness){
		"create":   func(h *autoHarness) { h.dev.createErr = errors.New("db") },
		"link":     func(h *autoHarness) { h.lk.linkErr = errors.New("db") },
		"getAd":    func(h *autoHarness) { h.lk.getErr = errors.New("db") },
		"listAd":   func(h *autoHarness) { h.lk.listErr = errors.New("db") },
		"findSer":  func(h *autoHarness) { h.dev.findErr = errors.New("db") },
		"noCreate": nil,
	}
	for name, mod := range mods {
		t.Run(name, func(t *testing.T) {
			h := newAuto(t, nil)
			if mod != nil {
				mod(h)
			}
			h.watch(t, "s1")
			h.br.rx(t, "s1", fgStatus)
			h.waitFor(t, "identified", func() bool { return h.svc.VendorFor("s1").Source == SourceFingerprint })
			time.Sleep(5 * time.Millisecond)
			if name == "findSer" {
				if h.lk.deviceOf("ad-s1") == "" {
					t.Fatal("serial lookup failure must fall back to a new device")
				}
				return
			}
			if name == "noCreate" {
				return
			}
			if h.lk.deviceOf("ad-s1") != "" {
				t.Fatal("linked despite error")
			}
		})
	}
	t.Run("both names taken", func(t *testing.T) {
		h := newAuto(t, nil)
		h.dev.mu.Lock()
		h.dev.m["a"] = contracts.Device{ID: "a", Name: "DC-FW01", Inventory: contracts.DeviceInventory{Serial: contracts.InventoryField{Value: "OTHER"}}}
		h.dev.m["b"] = contracts.Device{ID: "b", Name: "DC-FW01 (CONSOLE-01)"}
		h.dev.mu.Unlock()
		h.watch(t, "s1")
		h.br.rx(t, "s1", fgStatus)
		h.waitFor(t, "identified", func() bool { return h.svc.VendorFor("s1").Source == SourceFingerprint })
		if len(h.dev.createdIDs()) != 0 {
			t.Fatal("unexpected create")
		}
	})
}

func TestAutoLinkNeedsAdapterAndCatalog(t *testing.T) {
	h := newHarness(t, nil)
	h.res.set("s1", "", "")
	h.watch(t, "s1")
	h.br.rx(t, "s1", fgStatus)
	h.waitFor(t, "live", func() bool { return h.svc.VendorFor("s1").Source == SourceFingerprint })
	if id := h.svc.IdentifiedFor(context.Background(), ""); id.Vendor != "" {
		t.Fatalf("session without adapter must not persist: %+v", id)
	}
	// Serial-only identification (no hostname) names the device by serial.
	h2 := newAuto(t, nil)
	h2.watch(t, "s1")
	h2.br.rx(t, "s1", "Serial number: FG100F0000000002\r\nFortiGate-100F (09:41-01.22.2024)\r\n")
	h2.waitFor(t, "linked", func() bool { return h2.lk.deviceOf("ad-s1") != "" })
	if d, _ := h2.dev.Get(context.Background(), h2.lk.deviceOf("ad-s1")); d.Name != "FG100F0000000002" {
		t.Fatalf("%+v", d)
	}
}

func TestFillInfoPriorities(t *testing.T) {
	inv := contracts.DeviceInventory{Hostname: contracts.InventoryField{Value: "inv-host"}}
	var vi VendorInfo
	fillInfo(&vi, inv, vendorResult("fortinet", 0.9, "live-host"), Identified{Hostname: "id-host"}, 0.6)
	if vi.Hostname != "live-host" || vi.Source != SourceFingerprint {
		t.Fatalf("%+v", vi)
	}
	vi = VendorInfo{}
	fillInfo(&vi, inv, vendorResult("", 0, ""), Identified{Hostname: "id-host"}, 0.6)
	if vi.Hostname != "inv-host" {
		t.Fatalf("%+v", vi)
	}
	vi = VendorInfo{}
	fillInfo(&vi, contracts.DeviceInventory{}, vendorResult("", 0, ""), Identified{Vendor: "cisco", Hostname: "id-host", Confidence: 0.8}, 0.6)
	if vi.Hostname != "id-host" || vi.Vendor != "cisco" || vi.Confidence != 0.8 || vi.Source != SourceInventory {
		t.Fatalf("%+v", vi)
	}
	manual := contracts.DeviceInventory{Vendor: contracts.InventoryField{Value: "juniper", Source: SourceManual}}
	vi = VendorInfo{}
	fillInfo(&vi, manual, vendorResult("", 0, ""), Identified{Hostname: "id-host"}, 0.6)
	if vi.Hostname != "" || vi.Source != SourceManual {
		t.Fatalf("manual override must not show identified hostname: %+v", vi)
	}
}

func TestGlobalSettingsAndIdentifiedREST(t *testing.T) {
	h := newHarness(t, nil)
	mux := http.NewServeMux()
	h.svc.Register(mux)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}
	if r := do("GET", "/api/v1/inventory/settings", ""); r.Code != 200 || !strings.Contains(r.Body.String(), `"auto_create_devices":true`) {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if r := do("PUT", "/api/v1/inventory/settings", `{"auto_create_devices":false}`); r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if r := do("GET", "/api/v1/inventory/settings", ""); !strings.Contains(r.Body.String(), `"auto_create_devices":false`) {
		t.Fatalf("%s", r.Body)
	}
	if r := do("PUT", "/api/v1/inventory/settings", `nope`); r.Code != 400 {
		t.Fatalf("%d", r.Code)
	}
	if r := do("GET", "/api/v1/adapters/ad-s1/identified", ""); r.Code != 200 || !strings.Contains(r.Body.String(), `"confidence":0`) {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	h.svc.o.Settings = errSettings{}
	if r := do("PUT", "/api/v1/inventory/settings", `{"auto_create_devices":true}`); r.Code != 500 {
		t.Fatalf("%d", r.Code)
	}
	if !h.svc.AutoCreateDevices(context.Background()) {
		t.Fatal("store error must fall back to the default (on)")
	}
}
