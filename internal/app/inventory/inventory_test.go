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

func TestNewValidates(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("expected error")
	}
}

func TestOptionsDefaults(t *testing.T) {
	var o Options
	o.defaults()
	if o.MaxSessions != 64 || o.MinConfidence != 0.6 || o.Window != 4096 || o.MaxBytes != 256<<10 ||
		o.StableBytes != 32<<10 || o.EvalInterval != time.Second || o.ResyncInterval != 30*time.Second ||
		o.ProbeGap != 500*time.Millisecond || o.MaxProbes != 8 || o.Settings == nil || o.Clock == nil || o.Logger == nil {
		t.Fatalf("defaults: %+v", o)
	}
}

func TestRealClock(t *testing.T) {
	c := realClock{}
	if c.Now().Location() != time.UTC {
		t.Fatal("not UTC")
	}
	<-c.After(time.Millisecond)
	tk := c.NewTicker(time.Millisecond)
	<-tk.C()
	tk.Stop()
}

func TestFingerprintAppliesAndEmits(t *testing.T) {
	h := newHarness(t, nil)
	h.watch(t, "s1")
	if p := h.br.attaches[0]; p.Source != contracts.SourceSystem || p.ClientID != "inventory:s1" {
		t.Fatalf("principal %+v", p)
	}
	h.br.rx(t, "s1", fortiStatus)
	h.waitFor(t, "inventory applied", func() bool { return h.dev.inv("dev1").Serial.Value != "" })
	inv := h.dev.inv("dev1")
	if inv.Vendor.Value != "fortinet" || inv.Platform.Value != "fortigate" || inv.Model.Value != "FortiGate-60F" ||
		inv.Serial.Value != "FGT60F0000000001" || inv.Hostname.Value != "FGT-LAB-A" || inv.Version.Value != "7.4.3" ||
		inv.HARole.Value != "standalone" || inv.Vendor.Source != "fingerprint" {
		t.Fatalf("inventory %+v", inv)
	}
	h.waitFor(t, "event", func() bool { return len(h.ev.list()) > 0 })
	ev := h.ev.list()[0]
	if ev.Type != EventUpdated || ev.Category != EventCategory || ev.DeviceID != "dev1" || ev.SessionID != "s1" ||
		ev.AdapterID != "ad-s1" || ev.Source != contracts.SourceSystem || ev.TS.IsZero() {
		t.Fatalf("event %+v", ev)
	}
	changed := ev.Data["changed"].([]string)
	if len(changed) != 7 {
		t.Fatalf("changed %v", changed)
	}
	vi := h.svc.VendorFor("s1")
	if vi.Vendor != "fortinet" || vi.Platform != "fortigate" || vi.Source != SourceFingerprint || vi.State != StateWatching || vi.Bytes == 0 {
		t.Fatalf("vendor info %+v", vi)
	}
	// Same output again: no new apply, no new event.
	n := len(h.ev.list())
	h.br.rx(t, "s1", "\r\nFGT-LAB-A # ")
	for range 5 {
		h.clk.Tick()
		time.Sleep(2 * time.Millisecond)
	}
	if len(h.ev.list()) != n {
		t.Fatal("unchanged result emitted again")
	}
}

func TestManualAndLockedFieldsKept(t *testing.T) {
	h := newHarness(t, nil)
	h.dev.setInv("dev1", contracts.DeviceInventory{
		Hostname: contracts.InventoryField{Value: "MY-NAME", Source: "manual"},
		Serial:   contracts.InventoryField{Value: "FT000001", Source: "fingerprint", Locked: true},
	})
	h.watch(t, "s1")
	h.br.rx(t, "s1", fortiStatus)
	h.waitFor(t, "applied", func() bool { return h.dev.inv("dev1").Model.Value != "" })
	inv := h.dev.inv("dev1")
	if inv.Hostname.Value != "MY-NAME" || inv.Hostname.Source != "manual" || inv.Serial.Value != "FT000001" {
		t.Fatalf("manual/locked overwritten: %+v", inv)
	}
	var ev contracts.Event
	for _, e := range h.ev.list() {
		if e.Type == EventUpdated {
			ev = e
		}
	}
	for _, c := range ev.Data["changed"].([]string) {
		if c == "hostname" || c == "serial" {
			t.Fatalf("changed includes %s", c)
		}
	}
}

func TestVendorOverrideShortCircuits(t *testing.T) {
	h := newHarness(t, nil)
	h.dev.setInv("dev1", contracts.DeviceInventory{
		Vendor:   contracts.InventoryField{Value: "cisco", Source: "manual"},
		Platform: contracts.InventoryField{Value: "ios", Source: "manual"},
	})
	h.watch(t, "s1")
	if vi := h.svc.VendorFor("s1"); vi.Vendor != "cisco" || vi.Platform != "ios" || vi.Source != SourceManual || vi.Confidence != 1 {
		t.Fatalf("override %+v", vi)
	}
	h.br.rx(t, "s1", fortiStatus)
	h.waitFor(t, "evaluated", func() bool { return h.svc.watcher("s1").result().Vendor == "fortinet" })
	for range 5 {
		h.clk.Tick()
		time.Sleep(2 * time.Millisecond)
	}
	if inv := h.dev.inv("dev1"); inv.Serial.Value != "" || inv.Vendor.Value != "cisco" {
		t.Fatalf("fields of other vendor applied: %+v", inv)
	}
	if vi := h.svc.VendorFor("s1"); vi.Vendor != "cisco" {
		t.Fatalf("override lost %+v", vi)
	}
	if len(h.ev.list()) != 0 {
		t.Fatal("event emitted")
	}
}

func TestBelowThresholdNotApplied(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.MinConfidence = 0.9 })
	h.watch(t, "s1")
	h.br.rx(t, "s1", "\r\nFGT-LAB-A # ")
	h.waitFor(t, "evaluated", func() bool { return h.svc.watcher("s1").result().Vendor != "" })
	if inv := h.dev.inv("dev1"); inv.Vendor.Value != "" {
		t.Fatalf("applied below threshold: %+v", inv)
	}
	if vi := h.svc.VendorFor("s1"); vi.Source != SourceNone {
		t.Fatalf("vendor info %+v", vi)
	}
}

func TestStableKeepsTrackingPrompts(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.StableBytes = 16 })
	h.watch(t, "s1")
	h.br.rx(t, "s1", fortiStatus)
	h.waitFor(t, "applied", func() bool { return h.dev.inv("dev1").Serial.Value != "" })
	h.br.rx(t, "s1", strings.Repeat("noise line\r\n", 4))
	h.waitFor(t, "stable", func() bool { return h.svc.VendorFor("s1").State == StateStable })
	// The full fingerprint ended but the session stays attached for prompt tracking.
	select {
	case <-h.br.sub("s1").closed:
		t.Fatal("subscription closed; prompt tracking needs it")
	case <-time.After(20 * time.Millisecond):
	}
	if vi := h.svc.VendorFor("s1"); vi.Vendor != "fortinet" || vi.Source != SourceFingerprint {
		t.Fatalf("result lost after stop: %+v", vi)
	}
	// Re-watching the same session/device is a no-op.
	h.watch(t, "s1")
	if h.br.subCount("s1") != 1 {
		t.Fatal("re-attached")
	}
}

func TestExhaustedStops(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.MaxBytes = 64 })
	h.watch(t, "s1")
	h.br.rx(t, "s1", strings.Repeat("x", 100))
	h.waitFor(t, "exhausted", func() bool { return h.svc.VendorFor("s1").State == StateExhausted })
	if vi := h.svc.VendorFor("s1"); vi.Bytes != 64 {
		t.Fatalf("bytes %d", vi.Bytes)
	}
}

func TestSessionEvents(t *testing.T) {
	h := newHarness(t, nil)
	h.watch(t, "s1")
	sub := h.br.sub("s1")
	sub.ch <- contracts.Frame{Dir: contracts.DirRX} // empty: ignored
	sub.ch <- contracts.Frame{Dir: contracts.DirEvent}
	sub.ch <- contracts.Frame{Dir: contracts.DirTX, Data: []byte("x")}
	sub.ch <- contracts.Frame{Dir: contracts.DirRX, Data: []byte("Version: FortiGate-60F v7.4.3,build1\r\n")}
	sub.ch <- contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvDeviceBack}}
	sub.ch <- contracts.Frame{Dir: contracts.DirRX, Data: []byte("Serial-Number: FGT60F0000000001\r\n")}
	sub.ch <- contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvClosed}}
	deadline := time.Now().Add(5 * time.Second)
	for h.svc.VendorFor("s1").State != StateStopped {
		if time.Now().After(deadline) {
			t.Fatal("not stopped")
		}
		time.Sleep(2 * time.Millisecond)
	}
	// Evidence from before device_back was discarded: the serial line alone is weak.
	res := h.svc.watcher("s1").result()
	if res.Confidence >= 0.6 || res.Fields["model"].Value != "" {
		t.Fatalf("pre-reset evidence kept: %+v", res)
	}
	if vi := h.svc.VendorFor("s1"); vi.Bytes != int64(len("Serial-Number: FGT60F0000000001\r\n")) {
		t.Fatalf("bytes %d", vi.Bytes)
	}
}

func TestSubscriptionEndEvaluates(t *testing.T) {
	h := newHarness(t, nil)
	h.watch(t, "s1")
	sub := h.br.sub("s1")
	sub.ch <- contracts.Frame{Dir: contracts.DirRX, Data: []byte(fortiStatus)}
	close(sub.ch)
	h.waitFor(t, "stopped", func() bool { return h.svc.VendorFor("s1").State == StateStopped })
	if inv := h.dev.inv("dev1"); inv.Vendor.Value != "fortinet" {
		t.Fatalf("not applied on close: %+v", inv)
	}
}

func TestApplyErrorsRetry(t *testing.T) {
	h := newHarness(t, nil)
	h.watch(t, "s1")
	h.dev.mu.Lock()
	h.dev.applyErr = errors.New("db down")
	h.dev.mu.Unlock()
	h.br.rx(t, "s1", fortiStatus)
	h.waitFor(t, "evaluated", func() bool { return h.svc.watcher("s1").result().Vendor != "" })
	h.dev.mu.Lock()
	h.dev.applyErr = nil
	h.dev.getErr = errors.New("db down")
	h.dev.mu.Unlock()
	h.br.rx(t, "s1", "\r\n")
	for range 3 {
		h.clk.Tick()
		time.Sleep(2 * time.Millisecond)
	}
	h.dev.mu.Lock()
	h.dev.getErr = nil
	h.dev.mu.Unlock()
	h.br.rx(t, "s1", "\r\n")
	h.waitFor(t, "applied after retry", func() bool { return h.dev.inv("dev1").Vendor.Value == "fortinet" })
}

func TestPublishErrorLogged(t *testing.T) {
	h := newHarness(t, nil)
	h.ev.err = errors.New("full")
	h.watch(t, "s1")
	h.br.rx(t, "s1", fortiStatus)
	h.waitFor(t, "applied", func() bool { return h.dev.inv("dev1").Vendor.Value != "" })
}

func TestWatchFilters(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	cases := []contracts.Session{
		{ID: "sh", Kind: contracts.KindShell, State: contracts.SessionActive},
		{ID: "c", Kind: contracts.KindSerial, State: contracts.SessionClosed},
	}
	for _, s := range cases {
		if ok, err := h.svc.Watch(ctx, s); ok || err != nil {
			t.Fatalf("%s: %v %v", s.ID, ok, err)
		}
	}
	h.res.set("gone", "nope", "")
	if _, err := h.svc.Watch(ctx, contracts.Session{ID: "gone", Kind: contracts.KindSSH}); err == nil {
		t.Fatal("expected not found for missing device")
	}
	h.res.err = errors.New("resolve")
	if _, err := h.svc.Watch(ctx, serialSession("s1")); err == nil {
		t.Fatal("expected resolve error")
	}
}

func TestMaxSessions(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.MaxSessions = 1 })
	h.br.sessions["s2"] = serialSession("s2")
	h.res.set("s2", "dev2", "")
	h.watch(t, "s1")
	_, err := h.svc.Watch(context.Background(), serialSession("s2"))
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrResourceLimit || h.svc.Skipped() != 1 {
		t.Fatalf("err %v skipped %d", err, h.svc.Skipped())
	}
}

func TestDeviceChangeRestarts(t *testing.T) {
	h := newHarness(t, nil)
	h.watch(t, "s1")
	h.res.set("s1", "dev2", "")
	h.watch(t, "s1")
	if h.svc.VendorFor("s1").DeviceID != "dev2" || h.br.subCount("s1") != 2 {
		t.Fatalf("not restarted: %+v", h.svc.VendorFor("s1"))
	}
	select {
	case <-h.br.subs["s1"][0].closed:
	default:
		t.Fatal("old subscription not closed")
	}
	// Unlinking the device keeps watching (and the evidence): sessions are
	// fingerprinted with or without a device.
	h.res.set("s1", "", "")
	if ok, _ := h.svc.Watch(context.Background(), serialSession("s1")); !ok || h.svc.watcher("s1") == nil ||
		h.svc.VendorFor("s1").DeviceID != "" || h.br.subCount("s1") != 2 {
		t.Fatalf("device removal should keep watching: %+v", h.svc.VendorFor("s1"))
	}
}

func TestAttachFailure(t *testing.T) {
	h := newHarness(t, nil)
	h.br.attachErr = errors.New("broker down")
	h.watch(t, "s1")
	if vi := h.svc.VendorFor("s1"); vi.State != StateStopped {
		t.Fatalf("%+v", vi)
	}
}

func TestReconcileAndRun(t *testing.T) {
	h := newHarness(t, nil)
	h.br.sessions["s2"] = serialSession("s2")
	h.br.sessions["s3"] = contracts.Session{ID: "s3", Kind: contracts.KindSerial, State: contracts.SessionClosed}
	h.res.set("s2", "dev2", "")
	h.res.set("s3", "dev2", "")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() { done <- h.svc.Run(ctx) }()
	h.waitFor(t, "watched", func() bool { return h.svc.watcher("s1") != nil && h.svc.watcher("s2") != nil })
	if h.svc.watcher("s3") != nil {
		t.Fatal("closed session watched")
	}
	h.br.mu.Lock()
	delete(h.br.sessions, "s2")
	h.br.mu.Unlock()
	h.waitFor(t, "unwatched", func() bool { return h.svc.watcher("s2") == nil })
	h.br.mu.Lock()
	h.br.listErr = errors.New("x")
	h.br.mu.Unlock()
	h.svc.Reconcile(context.Background()) // logged, no change
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Watch(context.Background(), serialSession("s1")); err == nil {
		t.Fatal("watch after close should fail")
	}
}

func TestVendorForContext(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	h.dev.setInv("dev1", contracts.DeviceInventory{Vendor: contracts.InventoryField{Value: "juniper", Source: "fingerprint"}})
	vi, err := h.svc.VendorForContext(ctx, "s1")
	if err != nil || vi.Vendor != "juniper" || vi.Source != SourceInventory || vi.DeviceID != "dev1" {
		t.Fatalf("%+v %v", vi, err)
	}
	if vi := h.svc.VendorFor("s1"); vi.Source != SourceNone {
		t.Fatalf("unwatched VendorFor %+v", vi)
	}
	h.watch(t, "s1")
	if vi, _ := h.svc.VendorForContext(ctx, "s1"); vi.State != StateWatching {
		t.Fatalf("%+v", vi)
	}
	if _, err := h.svc.VendorForContext(ctx, "missing"); err == nil {
		t.Fatal("expected not found")
	}
	h.br.sessions["sh"] = contracts.Session{ID: "sh", Kind: contracts.KindShell}
	if vi, err := h.svc.VendorForContext(ctx, "sh"); err != nil || vi.Source != SourceNone {
		t.Fatalf("%+v %v", vi, err)
	}
	h.br.sessions["nodev"] = contracts.Session{ID: "nodev", Kind: contracts.KindSSH}
	if vi, err := h.svc.VendorForContext(ctx, "nodev"); err != nil || vi.DeviceID != "" {
		t.Fatalf("%+v %v", vi, err)
	}
	h.br.sessions["bad"] = contracts.Session{ID: "bad", Kind: contracts.KindSSH}
	h.res.set("bad", "missing-dev", "")
	if _, err := h.svc.VendorForContext(ctx, "bad"); err == nil {
		t.Fatal("expected device error")
	}
	h.res.err = errors.New("resolve")
	if _, err := h.svc.VendorForContext(ctx, "nodev"); err == nil {
		t.Fatal("expected resolve error")
	}
}

func TestSelectVendor(t *testing.T) {
	live := vendor.FingerprintResult{Vendor: "fortinet", Platform: "fortigate", Confidence: 0.9, PlatformConfidence: 0.3}
	if v, p, _, src := selectVendor(contracts.DeviceInventory{}, live, 0.6); v != "fortinet" || p != "" || src != SourceFingerprint {
		t.Fatalf("%s %s %s", v, p, src)
	}
	locked := contracts.DeviceInventory{Vendor: contracts.InventoryField{Value: "arista", Locked: true}}
	if v, _, _, src := selectVendor(locked, live, 0.6); v != "arista" || src != SourceManual {
		t.Fatalf("%s %s", v, src)
	}
	if _, _, _, src := selectVendor(contracts.DeviceInventory{}, vendor.FingerprintResult{}, 0.6); src != SourceNone {
		t.Fatal(src)
	}
}

func TestSignature(t *testing.T) {
	if signature(vendor.FingerprintResult{}, 0.5) != "" {
		t.Fatal("empty vendor")
	}
	a := signature(vendor.FingerprintResult{Vendor: "x", Platform: "p", PlatformConfidence: 0.9}, 0.5)
	b := signature(vendor.FingerprintResult{Vendor: "x", Platform: "p", PlatformConfidence: 0.1}, 0.5)
	if a == b {
		t.Fatal("platform confidence ignored")
	}
}

func TestSetField(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	h.watch(t, "s1")
	p := contracts.Principal{Name: "anonymous"}
	val, lock := "cisco", true
	dev, err := h.svc.SetField(ctx, "dev1", "vendor", FieldUpdate{Value: &val, Locked: &lock}, p)
	if err != nil || dev.Inventory.Vendor != (contracts.InventoryField{Value: "cisco", Source: "manual", Locked: true}) {
		t.Fatalf("%+v %v", dev.Inventory.Vendor, err)
	}
	if vi := h.svc.VendorFor("s1"); vi.Vendor != "cisco" || vi.Source != SourceManual {
		t.Fatalf("watcher cache not refreshed: %+v", vi)
	}
	ev := h.ev.list()[0]
	if ev.Source != contracts.SourceREST || ev.Data["origin"] != SourceManual || ev.DeviceID != "dev1" {
		t.Fatalf("event %+v", ev)
	}
	empty := ""
	dev, err = h.svc.SetField(ctx, "dev1", "vendor", FieldUpdate{Value: &empty}, contracts.Principal{Source: contracts.SourceMCP})
	if err != nil || dev.Inventory.Vendor != (contracts.InventoryField{Locked: true}) {
		t.Fatalf("clear: %+v %v", dev.Inventory.Vendor, err)
	}
	if h.ev.list()[1].Source != contracts.SourceMCP {
		t.Fatal("source not propagated")
	}
	bad := "a\x01b"
	long := strings.Repeat("a", 200)
	for name, tc := range map[string]struct {
		dev, field string
		u          FieldUpdate
		code       contracts.ErrorCode
	}{
		"empty":   {"dev1", "vendor", FieldUpdate{}, contracts.ErrInvalid},
		"control": {"dev1", "vendor", FieldUpdate{Value: &bad}, contracts.ErrInvalid},
		"long":    {"dev1", "vendor", FieldUpdate{Value: &long}, contracts.ErrInvalid},
		"field":   {"dev1", "color", FieldUpdate{Value: &val}, contracts.ErrInvalid},
		"device":  {"nope", "vendor", FieldUpdate{Value: &val}, contracts.ErrNotFound},
	} {
		_, err := h.svc.SetField(ctx, tc.dev, tc.field, tc.u, p)
		var ce *contracts.Error
		if !errors.As(err, &ce) || ce.Code != tc.code {
			t.Errorf("%s: %v", name, err)
		}
	}
	h.dev.updateErr = errors.New("db")
	if _, err := h.svc.SetField(ctx, "dev1", "model", FieldUpdate{Locked: &lock}, p); err == nil {
		t.Fatal("expected update error")
	}
}

func TestFieldPtrAll(t *testing.T) {
	var inv contracts.DeviceInventory
	for _, n := range fieldNames {
		if fieldPtr(&inv, n) == nil {
			t.Fatal(n)
		}
	}
	if fieldPtr(&inv, "x") != nil {
		t.Fatal("unknown")
	}
}

func TestSettings(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	if ds, err := h.svc.DeviceSettings(ctx, "dev1"); err != nil || ds.AllowActiveProbe {
		t.Fatal(ds, err)
	}
	if err := h.svc.SetDeviceSettings(ctx, "nope", DeviceSettings{}); err == nil {
		t.Fatal("unknown device accepted")
	}
	if err := h.svc.SetAdapterSettings(ctx, "", DeviceSettings{}); err == nil {
		t.Fatal("empty adapter accepted")
	}
	if ok, _ := h.svc.activeAllowed(ctx, "dev1", ""); ok {
		t.Fatal("allowed by default")
	}
	if err := h.svc.SetAdapterSettings(ctx, "ad-s1", DeviceSettings{AllowActiveProbe: true}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := h.svc.activeAllowed(ctx, "dev1", "ad-s1"); !ok {
		t.Fatal("adapter setting ignored")
	}
	if as, _ := h.svc.AdapterSettings(ctx, "ad-s1"); !as.AllowActiveProbe {
		t.Fatal("adapter settings")
	}
	if err := h.svc.SetDeviceSettings(ctx, "dev1", DeviceSettings{AllowActiveProbe: true}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := h.svc.activeAllowed(ctx, "dev1", ""); !ok {
		t.Fatal("device setting ignored")
	}
}

func TestMemSettings(t *testing.T) {
	m := NewMemSettings(1)
	ctx := context.Background()
	if err := m.Set(ctx, "a", 1); err == nil {
		t.Fatal("wrong type accepted")
	}
	if err := m.Set(ctx, "a", DeviceSettings{AllowActiveProbe: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.Set(ctx, "b", DeviceSettings{}); err == nil {
		t.Fatal("full store accepted")
	}
	if err := m.Set(ctx, "a", DeviceSettings{}); err != nil {
		t.Fatal("overwrite refused")
	}
	var x int
	if err := m.Get(ctx, "a", &x); err == nil {
		t.Fatal("wrong out type accepted")
	}
}

type errSettings struct{}

func (errSettings) Get(context.Context, string, any) error { return errors.New("db") }
func (errSettings) Set(context.Context, string, any) error { return errors.New("db") }

func TestSettingsStoreError(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.Settings = errSettings{} })
	if _, err := h.svc.activeAllowed(context.Background(), "dev1", "a"); err == nil {
		t.Fatal("expected error")
	}
	if _, err := h.svc.Inventory(context.Background(), "dev1"); err == nil {
		t.Fatal("expected error")
	}
	h.watch(t, "s1")
	if _, err := h.svc.Identify(context.Background(), "dev1", ""); err == nil {
		t.Fatal("expected error")
	}
}

type fakeAdapters map[string]contracts.Adapter

func (f fakeAdapters) Get(_ context.Context, id string) (contracts.Adapter, error) {
	a, ok := f[id]
	if !ok {
		return a, contracts.Errf(contracts.ErrNotFound, "adapter")
	}
	return a, nil
}

func TestResolver(t *testing.T) {
	ctx := context.Background()
	r := Resolver{
		Adapters: fakeAdapters{"a1": {ID: "a1", DeviceID: "d1"}},
		Profiles: func(_ context.Context, k contracts.SessionKind, id string) (string, error) {
			if id == "p1" && k == contracts.KindSSH {
				return "d2", nil
			}
			return "", nil
		},
	}
	if d, a, err := r.ResolveDevice(ctx, contracts.Session{Kind: contracts.KindSerial, Target: "a1"}); d != "d1" || a != "a1" || err != nil {
		t.Fatal(d, a, err)
	}
	if _, _, err := r.ResolveDevice(ctx, contracts.Session{Kind: contracts.KindSerial, Target: "x"}); err == nil {
		t.Fatal("missing adapter")
	}
	if d, _, _ := r.ResolveDevice(ctx, contracts.Session{Kind: contracts.KindSSH, Target: "p1"}); d != "d2" {
		t.Fatal(d)
	}
	if d, _, _ := r.ResolveDevice(ctx, contracts.Session{Kind: contracts.KindShell}); d != "" {
		t.Fatal(d)
	}
	var empty Resolver
	for _, k := range []contracts.SessionKind{contracts.KindSerial, contracts.KindTelnet} {
		if d, _, err := empty.ResolveDevice(ctx, contracts.Session{Kind: k}); d != "" || err != nil {
			t.Fatal(k, d, err)
		}
	}
}

func TestInventoryView(t *testing.T) {
	h := newHarness(t, nil)
	h.br.sessions["s0"] = serialSession("s0")
	h.res.set("s0", "dev1", "")
	h.watch(t, "s1")
	h.watch(t, "s0")
	v, err := h.svc.Inventory(context.Background(), "dev1")
	if err != nil || v.Name != "FGT-LAB-A" || len(v.Sessions) != 2 || v.Sessions[0].SessionID != "s0" {
		t.Fatalf("%+v %v", v, err)
	}
	if _, err := h.svc.Inventory(context.Background(), "nope"); err == nil {
		t.Fatal("expected not found")
	}
}

func TestConfidenceCrossingApplies(t *testing.T) {
	h := newHarness(t, nil)
	h.watch(t, "s1")
	h.br.rx(t, "s1", "FGT-LAB-A # \r\n")
	h.waitFor(t, "weak result", func() bool { return h.svc.watcher("s1").result().Vendor != "" })
	if c := h.svc.watcher("s1").result().Confidence; c >= 0.6 {
		t.Fatalf("precondition: confidence %v", c)
	}
	h.br.rx(t, "s1", "FortiOS\r\nOperation Mode: NAT\r\nCurrent virtual domain: root\r\n")
	h.waitFor(t, "applied after crossing threshold", func() bool {
		inv := h.dev.inv("dev1")
		return inv.Vendor.Value == "fortinet" && inv.Hostname.Value == "FGT-LAB-A"
	})
}

func TestStoppedWatcherReattaches(t *testing.T) {
	h := newHarness(t, nil)
	h.br.attachErr = errors.New("broker restarting")
	h.watch(t, "s1")
	h.br.mu.Lock()
	h.br.attachErr = nil
	h.br.mu.Unlock()
	h.svc.Reconcile(context.Background())
	if h.br.subCount("s1") != 1 || h.svc.VendorFor("s1").State != StateWatching {
		t.Fatalf("not re-attached: %+v", h.svc.VendorFor("s1"))
	}
	// subscription ends (broker restart): next reconcile re-attaches
	close(h.br.sub("s1").ch)
	h.waitFor(t, "stopped", func() bool { return h.svc.VendorFor("s1").State == StateStopped })
	h.svc.Reconcile(context.Background())
	if h.br.subCount("s1") != 2 {
		t.Fatal("not re-attached after subscription end")
	}
	h.br.mu.Lock()
	h.br.attachErr = errors.New("still down")
	h.br.mu.Unlock()
	close(h.br.sub("s1").ch)
	h.waitFor(t, "stopped again", func() bool { return h.svc.VendorFor("s1").State == StateStopped })
	h.svc.Reconcile(context.Background()) // attach error logged
}
