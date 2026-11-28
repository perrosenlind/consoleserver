package wiring

import (
	"context"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// maxSerialScan bounds the device pages scanned when looking a device up by
// serial number (pages of 1000).
const maxSerialScan = 10

// invCatalog implements inventory.DeviceCatalog over the device repo.
type invCatalog struct{ r *db.DeviceRepo }

func (c invCatalog) Create(ctx context.Context, dv *contracts.Device) error {
	return c.r.Create(ctx, dv)
}

func (c invCatalog) GetByName(ctx context.Context, name string) (contracts.Device, error) {
	return c.r.GetByName(ctx, name)
}

func (c invCatalog) FindBySerial(ctx context.Context, serial string) (contracts.Device, bool, error) {
	cursor := ""
	for range maxSerialScan {
		page, err := c.r.List(ctx, db.ListOptions{Cursor: cursor, Limit: 1000})
		if err != nil {
			return contracts.Device{}, false, err
		}
		for _, d := range page.Items {
			if d.Inventory.Serial.Value == serial {
				return d, true, nil
			}
		}
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	return contracts.Device{}, false, nil
}

// invAdapters implements inventory.AdapterLinker over the adapter repo.
type invAdapters struct{ r *db.AdapterRepo }

func (a invAdapters) Get(ctx context.Context, id string) (contracts.Adapter, error) {
	return a.r.Get(ctx, id)
}

func (a invAdapters) List(ctx context.Context) ([]contracts.Adapter, error) {
	return a.r.List(ctx, db.AdapterFilter{})
}

func (a invAdapters) LinkDevice(ctx context.Context, adapterID, deviceID string) error {
	_, err := a.r.UpdateConfig(ctx, adapterID, db.AdapterConfig{DeviceID: &deviceID})
	return err
}
