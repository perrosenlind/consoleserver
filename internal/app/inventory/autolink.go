package inventory

import (
	"context"
	"errors"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Events emitted when the runtime creates or links a device on its own.
const (
	EventDeviceCreated = "inventory.device_created"
	EventDeviceLinked  = "inventory.device_linked"
)

// SettingAutoCreate is the settings key of the global auto-create switch
// (JSON boolean, default true).
const SettingAutoCreate = "inventory.auto_create_devices"

// DeviceCatalog creates and finds devices for auto-linking. It is optional;
// without it (or without Adapters) no device is ever created or linked.
type DeviceCatalog interface {
	Create(ctx context.Context, dv *contracts.Device) error
	// GetByName returns a not_found contracts.Error for unknown names.
	GetByName(ctx context.Context, name string) (contracts.Device, error)
	// FindBySerial returns the device whose inventory serial equals serial.
	FindBySerial(ctx context.Context, serial string) (contracts.Device, bool, error)
}

// AdapterLinker reads adapters and sets their connected device.
type AdapterLinker interface {
	Get(ctx context.Context, id string) (contracts.Adapter, error)
	List(ctx context.Context) ([]contracts.Adapter, error)
	// LinkDevice sets the adapter's device_id.
	LinkDevice(ctx context.Context, adapterID, deviceID string) error
}

// Identified is the passive identification of the equipment behind an
// adapter, persisted per adapter so it survives restarts and works without a
// linked device.
type Identified struct {
	Vendor     string    `json:"vendor,omitempty"`
	Platform   string    `json:"platform,omitempty"`
	Hostname   string    `json:"hostname,omitempty"`
	Model      string    `json:"model,omitempty"`
	Serial     string    `json:"serial,omitempty"`
	Version    string    `json:"version,omitempty"`
	HARole     string    `json:"ha_role,omitempty"`
	Confidence float64   `json:"confidence"`
	UpdatedAt  time.Time `json:"updated_at,omitempty"`
}

func identifiedKey(adapterID string) string { return "inventory.identified." + adapterID }

func isNotFound(err error) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == contracts.ErrNotFound
}

func (s *Service) loadIdentified(ctx context.Context, adapterID string) (Identified, bool) {
	var id Identified
	if err := s.o.Settings.Get(ctx, identifiedKey(adapterID), &id); err != nil {
		if !isNotFound(err) {
			s.o.Logger.Debug("inventory: load identified", "adapter", adapterID, "err", err)
		}
		return Identified{}, false
	}
	return id, id.Vendor != ""
}

// IdentifiedFor returns the persisted identification of an adapter (the zero
// value when nothing was identified yet).
func (s *Service) IdentifiedFor(ctx context.Context, adapterID string) Identified {
	id, _ := s.loadIdentified(ctx, adapterID)
	return id
}

func identifiedFrom(res vendor.FingerprintResult, minConf float64, at time.Time) Identified {
	id := Identified{Vendor: res.Vendor, Confidence: res.Confidence, UpdatedAt: at}
	if res.PlatformConfidence >= minConf {
		id.Platform = res.Platform
	}
	id.Hostname = res.Fields[vendor.FieldHostname].Value
	id.Model = res.Fields[vendor.FieldModel].Value
	id.Serial = res.Fields[vendor.FieldSerial].Value
	id.Version = res.Fields[vendor.FieldVersion].Value
	id.HARole = res.Fields[vendor.FieldHARole].Value
	return id
}

// persistIdentified remembers a confident result on the watcher and, for
// serial sessions, in the settings store under the adapter id.
func (s *Service) persistIdentified(ctx context.Context, w *watcher, res vendor.FingerprintResult) {
	id := identifiedFrom(res, s.o.MinConfidence, s.o.Clock.Now())
	w.mu.Lock()
	prev := w.ident
	w.ident = id
	w.mu.Unlock()
	if w.adapterID == "" {
		return
	}
	prev.UpdatedAt, id.UpdatedAt = time.Time{}, time.Time{}
	if prev == id {
		return
	}
	id.UpdatedAt = s.o.Clock.Now()
	if err := s.o.Settings.Set(ctx, identifiedKey(w.adapterID), id); err != nil {
		s.o.Logger.Warn("inventory: persist identification", "adapter", w.adapterID, "err", err)
	}
}

// AutoCreateDevices reports the global auto-create switch (default true).
func (s *Service) AutoCreateDevices(ctx context.Context) bool {
	on := true
	if err := s.o.Settings.Get(ctx, SettingAutoCreate, &on); err != nil {
		return true
	}
	return on
}

// SetAutoCreateDevices stores the global auto-create switch.
func (s *Service) SetAutoCreateDevices(ctx context.Context, on bool) error {
	return s.o.Settings.Set(ctx, SettingAutoCreate, on)
}

// autoLink creates (or reuses) a device for an adapter that has none and links
// it. It never touches an adapter that already has a device (a user choice
// always wins), never takes a device that another present adapter uses, and
// leaves the inventory fill to the caller's normal apply path (which respects
// locked and manual fields).
func (s *Service) autoLink(ctx context.Context, w *watcher, res vendor.FingerprintResult) {
	if s.o.Catalog == nil || s.o.Adapters == nil || w.adapterID == "" {
		return
	}
	host := res.Fields[vendor.FieldHostname].Value
	serial := res.Fields[vendor.FieldSerial].Value
	name := host
	if name == "" {
		name = serial
	}
	if name == "" || !s.AutoCreateDevices(ctx) {
		return
	}
	s.linkMu.Lock()
	defer s.linkMu.Unlock()
	if w.devID() != "" {
		return
	}
	log := s.o.Logger.With("adapter", w.adapterID, "session", w.sessionID)
	ad, err := s.o.Adapters.Get(ctx, w.adapterID)
	if err != nil {
		log.Debug("inventory: auto-link: load adapter", "err", err)
		return
	}
	if ad.DeviceID != "" { // linked by the user meanwhile
		if dev, err := s.o.Devices.Get(ctx, ad.DeviceID); err == nil {
			w.setDevice(dev.ID, dev.Inventory)
		}
		return
	}
	if as, err := s.AdapterSettings(ctx, ad.ID); err == nil && as.NoAutoLink {
		return
	}
	all, err := s.o.Adapters.List(ctx)
	if err != nil {
		log.Debug("inventory: auto-link: list adapters", "err", err)
		return
	}
	inUse := map[string]bool{} // devices used by other present adapters
	for _, o := range all {
		if o.ID != ad.ID && o.DeviceID != "" && o.State == contracts.AdapterPresent {
			inUse[o.DeviceID] = true
		}
	}

	dev, found, skip := s.findDevice(ctx, name, serial, inUse)
	if skip {
		return
	}
	created := false
	if !found {
		label := ad.Name
		if label == "" {
			label = ad.ID
		}
		names := []string{name, name + " (" + label + ")"}
		for _, n := range names {
			nd := contracts.Device{Name: n, NameSource: contracts.NameSourceAuto}
			if err := s.o.Catalog.Create(ctx, &nd); err != nil {
				log.Debug("inventory: auto-link: create device", "name", n, "err", err)
				continue
			}
			dev, created = nd, true
			break
		}
		if !created {
			return
		}
	}
	if err := s.o.Adapters.LinkDevice(ctx, ad.ID, dev.ID); err != nil {
		log.Warn("inventory: auto-link: link device", "device", dev.ID, "err", err)
		return
	}
	s.recordAutoLink(ctx, ad.ID, dev.ID)
	w.setDevice(dev.ID, dev.Inventory)
	ev := contracts.Event{
		Severity: "info", Category: EventCategory, Type: EventDeviceCreated,
		SessionID: w.sessionID, AdapterID: ad.ID, DeviceID: dev.ID, Source: contracts.SourceSystem,
		Data: map[string]any{"name": dev.Name, "vendor": res.Vendor, "platform": res.Platform, "confidence": res.Confidence},
	}
	if created {
		ev.Message = "device " + dev.Name + " created from fingerprint of adapter " + ad.Name
		s.publish(ctx, ev)
	}
	ev.Type = EventDeviceLinked
	ev.Message = "device " + dev.Name + " linked to adapter " + ad.Name
	ev.Data = map[string]any{"name": dev.Name, "created": created}
	s.publish(ctx, ev)
}

// findDevice looks for an existing device matching serial, then name. skip
// reports that linking must not happen at all (the serial belongs to a
// device in use by another present adapter).
func (s *Service) findDevice(ctx context.Context, name, serial string, inUse map[string]bool) (dev contracts.Device, found, skip bool) {
	if serial != "" {
		d, ok, err := s.o.Catalog.FindBySerial(ctx, serial)
		if err != nil {
			s.o.Logger.Debug("inventory: auto-link: find by serial", "err", err)
		} else if ok {
			return d, !inUse[d.ID], inUse[d.ID]
		}
	}
	d, err := s.o.Catalog.GetByName(ctx, name)
	if err != nil {
		return contracts.Device{}, false, false
	}
	// Same name but a different unit (another serial) or in use elsewhere,
	// e.g. the two members of an HA pair: a new, disambiguated device.
	other := d.Inventory.Serial.Value
	if inUse[d.ID] || (other != "" && serial != "" && other != serial) {
		return contracts.Device{}, false, false
	}
	return d, true, false
}
