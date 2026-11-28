package inventory

import (
	"context"
	"maps"
	"slices"

	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// This file holds what happens after the equipment behind a session changed
// identity: hostname updates, auto-named devices following their hostname and
// a different unit (serial) appearing on an auto-linked adapter.

func autolinkKey(adapterID string) string { return "inventory.autolinked." + adapterID }

// autoLinkRec is the settings document remembering an automatic link.
type autoLinkRec struct {
	DeviceID string `json:"device_id"`
}

// recordAutoLink remembers that the runtime (not a user) linked deviceID to
// adapterID.
func (s *Service) recordAutoLink(ctx context.Context, adapterID, deviceID string) {
	if err := s.o.Settings.Set(ctx, autolinkKey(adapterID), autoLinkRec{DeviceID: deviceID}); err != nil {
		s.o.Logger.Warn("inventory: record auto-link", "adapter", adapterID, "err", err)
	}
}

// autoLinked reports whether the link adapterID -> deviceID was made by the
// runtime and not changed by a user since.
func (s *Service) autoLinked(ctx context.Context, adapterID, deviceID string) bool {
	var rec autoLinkRec
	return s.o.Settings.Get(ctx, autolinkKey(adapterID), &rec) == nil && rec.DeviceID != "" && rec.DeviceID == deviceID
}

// setLiveHostname makes host the hostname shown for the session, in the live
// result and the persisted per-adapter identification.
func (w *watcher) setLiveHostname(ctx context.Context, host string) {
	w.mu.Lock()
	if w.last.Vendor != "" {
		f := maps.Clone(w.last.Fields)
		if f == nil {
			f = map[string]vendor.FieldValue{}
		}
		fv := f[vendor.FieldHostname]
		fv.Value = host
		f[vendor.FieldHostname] = fv
		w.last.Fields = f
	}
	id := w.ident
	id.Hostname = host
	id.UpdatedAt = w.s.o.Clock.Now()
	w.ident = id
	w.mu.Unlock()
	if w.adapterID != "" && id.Vendor != "" {
		if err := w.s.o.Settings.Set(ctx, identifiedKey(w.adapterID), id); err != nil {
			w.s.o.Logger.Warn("inventory: persist hostname", "adapter", w.adapterID, "err", err)
		}
	}
}

// applyHostname records a hostname seen on the live prompt: in the device
// inventory (never over a locked or manual hostname) and the per-adapter
// identification, then lets an auto-named device follow it.
func (w *watcher) applyHostname(ctx context.Context, host string) {
	s := w.s
	old := w.curHostname()
	devID := w.devID()
	if devID == "" {
		w.setLiveHostname(ctx, host)
		s.publishHostname(ctx, w, "", old, host)
		return
	}
	dev, err := s.o.Devices.Get(ctx, devID)
	if err != nil {
		s.o.Logger.Warn("inventory: load device", "device", devID, "err", err)
		return
	}
	w.setInventory(dev.Inventory)
	if hf := dev.Inventory.Hostname; hf.Locked || hf.Source == SourceManual {
		s.o.Logger.Debug("inventory: hostname is manual/locked; prompt ignored", "device", devID, "seen", host)
		return
	}
	var fp contracts.DeviceInventory
	fp.Hostname.Value = host
	out, err := s.o.Devices.ApplyFingerprint(ctx, devID, fp)
	if err != nil {
		s.o.Logger.Warn("inventory: apply hostname", "device", devID, "err", err)
		return
	}
	for _, o := range s.watchersFor(devID) {
		o.setInventory(out.Inventory)
	}
	w.setLiveHostname(ctx, host)
	s.hostnameChanged(ctx, w, dev, out)
}

func (s *Service) publishHostname(ctx context.Context, w *watcher, devID, from, to string) {
	s.publish(ctx, contracts.Event{
		Severity: "info", Category: EventCategory, Type: EventHostnameChanged,
		Message:   "hostname changed from " + orDash(from) + " to " + to,
		SessionID: w.sessionID, AdapterID: w.adapterID, DeviceID: devID, Source: contracts.SourceSystem,
		Data: map[string]any{"from": from, "to": to},
	})
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// hostnameChanged runs after the inventory hostname of a device was updated
// from the live equipment: it emits the event (when there was a previous
// hostname) and renames an auto-named device.
func (s *Service) hostnameChanged(ctx context.Context, w *watcher, before, after contracts.Device) {
	from, to := before.Inventory.Hostname.Value, after.Inventory.Hostname.Value
	if from != to && from != "" {
		s.publishHostname(ctx, w, after.ID, from, to)
	}
	s.followName(ctx, w, after, to)
}

// adapterLabel is the adapter's name (or id) used to disambiguate device names.
func (s *Service) adapterLabel(ctx context.Context, w *watcher) string {
	if s.o.Adapters == nil || w.adapterID == "" {
		return w.adapterID
	}
	ad, err := s.o.Adapters.Get(ctx, w.adapterID)
	if err != nil {
		return w.adapterID
	}
	if ad.Name != "" {
		return ad.Name
	}
	return ad.ID
}

// followName renames an auto-named device to host. A device whose name a
// user chose is left alone; a taken name gets the adapter label appended.
func (s *Service) followName(ctx context.Context, w *watcher, dev contracts.Device, host string) {
	if dev.NameSource != contracts.NameSourceAuto || host == "" || dev.Name == host {
		return
	}
	names := []string{host}
	if label := s.adapterLabel(ctx, w); label != "" {
		names = append(names, host+" ("+label+")")
	}
	for _, n := range names {
		if n == dev.Name {
			return // already the best available name
		}
		if s.o.Catalog != nil {
			if ex, err := s.o.Catalog.GetByName(ctx, n); err == nil && ex.ID != dev.ID {
				continue
			}
		}
		nd := dev
		nd.Name, nd.Groups = n, nil
		if _, err := s.o.Devices.Update(ctx, nd); err != nil {
			s.o.Logger.Debug("inventory: rename device", "device", dev.ID, "name", n, "err", err)
			continue
		}
		s.publish(ctx, contracts.Event{
			Severity: "info", Category: EventCategory, Type: EventDeviceRenamed,
			Message:   "device " + dev.Name + " renamed to " + n + " (follows hostname)",
			SessionID: w.sessionID, AdapterID: w.adapterID, DeviceID: dev.ID, Source: contracts.SourceSystem,
			Data: map[string]any{"from": dev.Name, "to": n},
		})
		return
	}
}

// handleMismatch compares the serial of a confident result with the linked
// device. A different serial means different equipment: an auto-linked device
// is unlinked (and kept) so a new one can be created; a device the user linked
// or a locked serial only yields a warning and the usual field updates. It
// reports whether the adapter was unlinked.
func (w *watcher) handleMismatch(ctx context.Context, res vendor.FingerprintResult) bool {
	s := w.s
	newSerial := res.Fields[vendor.FieldSerial].Value
	devID := w.devID()
	if newSerial == "" || devID == "" {
		return false
	}
	dev, err := s.o.Devices.Get(ctx, devID)
	if err != nil {
		return false
	}
	sf := dev.Inventory.Serial
	if sf.Value == "" || sf.Value == newSerial {
		return false
	}
	auto := w.adapterID != "" && s.o.Adapters != nil && !sf.Locked && sf.Source != SourceManual &&
		s.autoLinked(ctx, w.adapterID, devID) && s.AutoCreateDevices(ctx)
	ev := contracts.Event{
		Category: EventCategory, Type: EventDeviceMismatch,
		SessionID: w.sessionID, AdapterID: w.adapterID, DeviceID: devID, Source: contracts.SourceSystem,
		Data: map[string]any{"device": dev.Name, "expected_serial": sf.Value, "serial": newSerial, "hostname": res.Fields[vendor.FieldHostname].Value},
	}
	if !auto {
		if w.warnSerial == newSerial {
			return false
		}
		w.warnSerial = newSerial
		ev.Severity = "warning"
		ev.Message = "equipment with serial " + newSerial + " is connected to device " + dev.Name + " (serial " + sf.Value + "); link kept"
		ev.Data["action"] = "kept"
		s.publish(ctx, ev)
		return false
	}
	if err := s.o.Adapters.LinkDevice(ctx, w.adapterID, ""); err != nil {
		s.o.Logger.Warn("inventory: unlink device", "adapter", w.adapterID, "err", err)
		return false
	}
	_ = s.o.Settings.Set(ctx, autolinkKey(w.adapterID), autoLinkRec{})
	for _, o := range s.watchersFor(devID) {
		if o.adapterID == w.adapterID {
			o.setDevice("", contracts.DeviceInventory{})
		}
	}
	ev.Severity = "info"
	ev.Message = "different equipment (serial " + newSerial + ") on adapter; device " + dev.Name + " unlinked"
	ev.Data["action"] = "unlinked"
	s.publish(ctx, ev)
	return true
}

// hostnameIn reports whether the changed-field list contains the hostname.
func hostnameIn(changed []string) bool { return slices.Contains(changed, vendor.FieldHostname) }
