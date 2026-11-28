package wiring

import (
	"context"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestInventoryGlue(t *testing.T) {
	ctx := context.Background()
	d := openDB(t)
	cat := invCatalog{d.Devices()}
	ad := invAdapters{d.Adapters()}

	dv := contracts.Device{Name: "DC-FW01", Inventory: contracts.DeviceInventory{
		Serial: contracts.InventoryField{Value: "FGT60F0000000001", Source: "fingerprint"}}}
	if err := cat.Create(ctx, &dv); err != nil || dv.ID == "" {
		t.Fatalf("create: %v", err)
	}
	if got, err := cat.GetByName(ctx, "DC-FW01"); err != nil || got.ID != dv.ID {
		t.Fatalf("by name: %+v %v", got, err)
	}
	if got, ok, err := cat.FindBySerial(ctx, "FGT60F0000000001"); err != nil || !ok || got.ID != dv.ID {
		t.Fatalf("by serial: %+v %v %v", got, ok, err)
	}
	if _, ok, err := cat.FindBySerial(ctx, "NOPE"); err != nil || ok {
		t.Fatalf("unknown serial: %v %v", ok, err)
	}

	a, _, err := d.Adapters().MarkPresent(ctx, contracts.AdapterIdentity{Key: "k1", SerialNumber: "FT000001"}, "/dev/ttyUSB0", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := ad.LinkDevice(ctx, a.ID, dv.ID); err != nil {
		t.Fatal(err)
	}
	got, err := ad.Get(ctx, a.ID)
	if err != nil || got.DeviceID != dv.ID {
		t.Fatalf("link: %+v %v", got, err)
	}
	list, err := ad.List(ctx)
	if err != nil || len(list) != 1 || list[0].DeviceID != dv.ID {
		t.Fatalf("list: %+v %v", list, err)
	}
	if err := ad.LinkDevice(ctx, "missing", dv.ID); err == nil {
		t.Fatal("expected not found")
	}
}
