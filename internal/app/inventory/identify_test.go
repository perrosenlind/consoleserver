package inventory

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func fortiInv() contracts.DeviceInventory {
	return contracts.DeviceInventory{
		Vendor:   contracts.InventoryField{Value: "fortinet", Source: "fingerprint"},
		Platform: contracts.InventoryField{Value: "fortigate", Source: "fingerprint"},
	}
}

func TestIdentifyPassiveOnlyByDefault(t *testing.T) {
	h := newHarness(t, nil)
	h.dev.setInv("dev1", fortiInv())
	h.watch(t, "s1")
	res, err := h.svc.Identify(context.Background(), "dev1", "")
	if err != nil {
		t.Fatal(err)
	}
	if res.ActiveAllowed || res.SessionID != "s1" || res.Vendor != "fortinet" || len(res.Probes) != 1 || res.Probes[0].Kind != "passive" {
		t.Fatalf("%+v", res)
	}
	if got := h.br.sentData(); !slices.Equal(got, []string{"\r"}) {
		t.Fatalf("sent %q", got)
	}
	if p := h.br.sent[0].p; p.Source != contracts.SourceSystem {
		t.Fatalf("principal %+v", p)
	}
	if h.br.subCount("s1") != 2 {
		t.Fatal("identify did not restart the watcher")
	}
}

func TestIdentifyActiveWhenAllowed(t *testing.T) {
	h := newHarness(t, nil)
	h.dev.setInv("dev1", fortiInv())
	ctx := context.Background()
	if err := h.svc.SetDeviceSettings(ctx, "dev1", DeviceSettings{AllowActiveProbe: true}); err != nil {
		t.Fatal(err)
	}
	h.br.sendErr["get system ha status\r"] = contracts.Errf(contracts.ErrRiskBlocked, "blocked")
	h.watch(t, "s1")
	res, err := h.svc.Identify(ctx, "dev1", "s1")
	if err != nil {
		t.Fatal(err)
	}
	if !res.ActiveAllowed || len(res.Probes) != 3 {
		t.Fatalf("%+v", res)
	}
	if got := h.br.sentData(); !slices.Equal(got, []string{"\r", "get system status\r"}) {
		t.Fatalf("sent %q", got)
	}
	last := res.Probes[2]
	if last.Status != "error" || last.Code != string(contracts.ErrRiskBlocked) || last.Command != "get system ha status" {
		t.Fatalf("%+v", last)
	}
	if len(h.clk.afters) != 2 {
		t.Fatalf("gaps %v", h.clk.afters)
	}
}

func TestIdentifyUnknownVendorNoActive(t *testing.T) {
	h := newHarness(t, func(o *Options) { o.MaxProbes = 1 })
	ctx := context.Background()
	if err := h.svc.SetDeviceSettings(ctx, "dev1", DeviceSettings{AllowActiveProbe: true}); err != nil {
		t.Fatal(err)
	}
	h.br.sendErr["\r"] = errors.New("plain error")
	res, err := h.svc.Identify(ctx, "dev1", "") // not watched yet: found via ListSessions
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range res.Probes {
		if p.Kind != "passive" {
			t.Fatalf("active probe for unknown vendor: %+v", p)
		}
	}
	if res.Probes[0].Status != "error" || res.Probes[0].Code != "" {
		t.Fatalf("%+v", res.Probes[0])
	}
	for _, p := range res.Probes[1:] {
		if p.Status != "skipped" {
			t.Fatalf("over MaxProbes not skipped: %+v", p)
		}
	}
}

func TestIdentifyErrors(t *testing.T) {
	h := newHarness(t, nil)
	ctx := context.Background()
	code := func(err error) contracts.ErrorCode {
		var ce *contracts.Error
		if errors.As(err, &ce) {
			return ce.Code
		}
		return ""
	}
	if _, err := h.svc.Identify(ctx, "nope", ""); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := h.svc.Identify(ctx, "dev2", ""); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	if _, err := h.svc.Identify(ctx, "dev2", "s1"); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := h.svc.Identify(ctx, "dev1", "missing"); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	h.br.sessions["sh"] = contracts.Session{ID: "sh", Kind: contracts.KindShell}
	if _, err := h.svc.Identify(ctx, "dev1", "sh"); code(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	h.br.sessions["bad"] = contracts.Session{ID: "bad", Kind: contracts.KindSSH}
	h.res.set("bad", "missing-dev", "")
	if _, err := h.svc.Identify(ctx, "dev1", "bad"); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	h.svc.Unwatch("s1") // watched by the dev2/s1 attempt above
	h.br.listErr = errors.New("down")
	if _, err := h.svc.Identify(ctx, "dev1", ""); err == nil {
		t.Fatal("expected list error")
	}
	h.br.listErr = nil
	h.watch(t, "s1")
	h.br.attachErr = errors.New("attach")
	if _, err := h.svc.Identify(ctx, "dev1", ""); err == nil {
		t.Fatal("expected attach error")
	}
}

func TestIdentifyPicksLowestSession(t *testing.T) {
	h := newHarness(t, nil)
	h.br.sessions["s0"] = serialSession("s0")
	h.res.set("s0", "dev1", "")
	h.watch(t, "s1")
	h.watch(t, "s0")
	res, err := h.svc.Identify(context.Background(), "dev1", "")
	if err != nil || res.SessionID != "s0" {
		t.Fatalf("%+v %v", res, err)
	}
}
