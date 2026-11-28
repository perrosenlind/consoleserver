package vendorapi

import (
	"context"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// FingerprintRequest is POST /devices/{id}/fingerprint.
type FingerprintRequest struct {
	SessionID string `json:"session_id,omitempty"`
	// Probe sends the profile's passive probes (e.g. a bare CR) through the
	// broker; Active additionally sends its read-only active probe commands.
	// Probes pass the broker TX pipeline (mode, risk, redaction).
	Probe  bool `json:"probe,omitempty"`
	Active bool `json:"active,omitempty"`
	// DryRun fingerprints without saving.
	DryRun bool `json:"dry_run,omitempty"`
}

// FingerprintResponse reports the detection and what was applied.
type FingerprintResponse struct {
	DeviceID  string                   `json:"device_id"`
	SessionID string                   `json:"session_id,omitempty"`
	Result    vendor.FingerprintResult `json:"result"`
	Applied   []string                 `json:"applied"`
	// NotApplied lists detected fields kept because they are locked or set
	// manually (§22).
	NotApplied []string `json:"not_applied"`
	ProbesSent []string `json:"probes_sent,omitempty"`
	// ProbeError is set when probes could not be sent (fingerprinting still
	// used the recent output).
	ProbeError string                    `json:"probe_error,omitempty"`
	Inventory  contracts.DeviceInventory `json:"inventory"`
	Saved      bool                      `json:"saved"`
}

// Fingerprint runs fingerprinting for a device on demand.
func (s *Service) Fingerprint(ctx context.Context, deviceID string, req FingerprintRequest, p contracts.Principal) (FingerprintResponse, error) {
	if s.d.Devices == nil {
		return FingerprintResponse{}, contracts.Errf(contracts.ErrUnavailable, "device store not configured")
	}
	if deviceID == "" && req.SessionID != "" {
		id, err := s.sessionDevice(ctx, req.SessionID)
		if err != nil {
			return FingerprintResponse{}, err
		}
		deviceID = id
	}
	dv, err := s.d.Devices.GetDevice(ctx, deviceID)
	if err != nil {
		return FingerprintResponse{}, err
	}
	sid := req.SessionID
	if sid == "" && s.d.DeviceSession != nil {
		if sid, err = s.d.DeviceSession(ctx, deviceID); err != nil {
			return FingerprintResponse{}, err
		}
	}
	if sid == "" {
		return FingerprintResponse{}, invalid("session_id", "no session for device "+deviceID)
	}
	resp := FingerprintResponse{DeviceID: deviceID, SessionID: sid, Applied: []string{}, NotApplied: []string{}}
	var buf []byte
	if s.d.Output != nil {
		out, err := s.d.Output.RecentOutput(ctx, sid, s.d.MaxOutput)
		if err != nil {
			return FingerprintResponse{}, err
		}
		buf = append(buf, tail(out, s.d.MaxOutput)...)
	}
	if req.Probe {
		out, sent, err := s.probe(ctx, sid, dv, req.Active, p)
		resp.ProbesSent = sent
		if err != nil {
			resp.ProbeError = err.Error()
		}
		buf = append(buf, out...)
	}
	res := s.reg().Fingerprint(string(tail(buf, 2*s.d.MaxOutput)))
	resp.Result = res
	inv, changed := vendor.ApplyInventory(dv.Inventory, res, s.d.MinConfidence)
	if changed != nil {
		resp.Applied = changed
	}
	resp.NotApplied = notApplied(dv.Inventory, res, s.d.MinConfidence)
	resp.Inventory = inv
	if len(changed) > 0 && !req.DryRun {
		profile := ""
		if res.Confidence >= s.d.MinConfidence {
			profile = res.Vendor
		}
		if err := s.d.Devices.SaveInventory(ctx, deviceID, inv, profile); err != nil {
			return FingerprintResponse{}, err
		}
		resp.Saved = true
	}
	return resp, nil
}

func tail(b []byte, n int) []byte {
	if len(b) > n {
		return b[len(b)-n:]
	}
	return b
}

// notApplied lists result fields differing from inventory fields that are
// locked or manual.
func notApplied(inv contracts.DeviceInventory, res vendor.FingerprintResult, minConf float64) []string {
	out := []string{}
	if res.Vendor == "" || res.Confidence < minConf {
		return out
	}
	check := func(name string, f contracts.InventoryField, val string) {
		if val != "" && val != f.Value && (f.Locked || f.Source == "manual") {
			out = append(out, name)
		}
	}
	check("vendor", inv.Vendor, res.Vendor)
	if res.PlatformConfidence >= minConf {
		check(vendor.FieldPlatform, inv.Platform, res.Platform)
	}
	check(vendor.FieldHostname, inv.Hostname, res.Fields[vendor.FieldHostname].Value)
	check(vendor.FieldModel, inv.Model, res.Fields[vendor.FieldModel].Value)
	check(vendor.FieldSerial, inv.Serial, res.Fields[vendor.FieldSerial].Value)
	check(vendor.FieldVersion, inv.Version, res.Fields[vendor.FieldVersion].Value)
	check(vendor.FieldHARole, inv.HARole, res.Fields[vendor.FieldHARole].Value)
	return out
}

// probe sends the profile's probes on the session and collects RX for
// ProbeWait (bounded by MaxOutput). The vendor scope is the device's known
// vendor, or every vendor's passive probes when unknown.
func (s *Service) probe(ctx context.Context, sid string, dv contracts.Device, active bool, p contracts.Principal) ([]byte, []string, error) {
	if s.d.Broker == nil {
		return nil, nil, contracts.Errf(contracts.ErrUnavailable, "probing not available")
	}
	vid, _ := ResolveVendor(s.reg(), dv.Inventory.Vendor.Value)
	probes := s.reg().Probes(vid, dv.Inventory.Platform.Value, active && vid != "")
	cmds := []string{}
	seen := map[string]bool{}
	for _, pr := range probes {
		c := pr.Command
		if !strings.HasSuffix(c, "\r") && !strings.HasSuffix(c, "\n") {
			c += "\r"
		}
		if !seen[c] {
			seen[c] = true
			cmds = append(cmds, c)
		}
	}
	if len(cmds) == 0 {
		return nil, nil, nil
	}
	if p.ClientID == "" {
		p.ClientID = "fingerprint"
	}
	sub, err := s.d.Broker.Attach(ctx, sid, p, 0, false)
	if err != nil {
		return nil, nil, err
	}
	defer sub.Close()
	var sent []string
	for _, c := range cmds {
		if err := s.d.Broker.Send(ctx, sid, contracts.TXRequest{Data: []byte(c), Principal: p}); err != nil {
			return nil, sent, err
		}
		sent = append(sent, strings.TrimRight(c, "\r\n"))
	}
	var out []byte
	t := time.NewTimer(s.d.ProbeWait)
	defer t.Stop()
	for len(out) < s.d.MaxOutput {
		select {
		case <-ctx.Done():
			return out, sent, ctx.Err()
		case <-t.C:
			return out, sent, nil
		case f, ok := <-sub.Frames():
			if !ok {
				return out, sent, nil
			}
			if f.Dir == contracts.DirRX {
				out = append(out, f.Data...)
			}
		}
	}
	return tail(out, s.d.MaxOutput), sent, nil
}
