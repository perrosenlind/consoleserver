package inventory

import (
	"context"
	"errors"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ProbeResult is the outcome of sending one probe.
type ProbeResult struct {
	ID      string           `json:"id"`
	Kind    vendor.ProbeKind `json:"kind"`
	Command string           `json:"command"`
	Status  string           `json:"status"` // sent | error | skipped
	Code    string           `json:"code,omitempty"`
	Error   string           `json:"error,omitempty"`
}

// IdentifyResult is the response of Identify.
type IdentifyResult struct {
	DeviceID      string        `json:"device_id"`
	SessionID     string        `json:"session_id"`
	Vendor        string        `json:"vendor,omitempty"`
	Platform      string        `json:"platform,omitempty"`
	ActiveAllowed bool          `json:"active_allowed"`
	Probes        []ProbeResult `json:"probes"`
}

// findSession picks the watcher used by Identify: the given session (which
// must belong to deviceID) or any watched or open session of the device.
func (s *Service) findSession(ctx context.Context, deviceID, sessionID string) (*watcher, error) {
	if sessionID != "" {
		w := s.watcher(sessionID)
		if w == nil {
			sess, err := s.o.Sessions.GetSession(ctx, sessionID)
			if err != nil {
				return nil, err
			}
			if _, err := s.Watch(ctx, sess); err != nil {
				return nil, err
			}
			if w = s.watcher(sessionID); w == nil {
				return nil, contracts.Errf(contracts.ErrInvalid, "session "+sessionID+" has no associated device")
			}
		}
		if w.deviceID != deviceID {
			return nil, contracts.Errf(contracts.ErrInvalid, "session "+sessionID+" does not belong to device "+deviceID)
		}
		return w, nil
	}
	ws := s.watchersFor(deviceID)
	if len(ws) == 0 {
		list, err := s.o.Sessions.ListSessions(ctx)
		if err != nil {
			return nil, err
		}
		for _, sess := range list {
			if ok, _ := s.Watch(ctx, sess); ok {
				if w := s.watcher(sess.ID); w != nil && w.deviceID == deviceID {
					ws = append(ws, w)
					break
				}
			}
		}
	}
	if len(ws) == 0 {
		return nil, contracts.Errf(contracts.ErrConflict, "no open session for device "+deviceID)
	}
	best := ws[0]
	for _, w := range ws[1:] {
		if w.sessionID < best.sessionID {
			best = w
		}
	}
	return best, nil
}

// Identify ("Identify device now") restarts fingerprinting on a session of
// the device and sends probes. Passive probes are always sent; active
// (read-only command) probes only when the device or adapter allows them and
// the vendor is known (override, live detection or stored inventory), so
// commands of the wrong vendor are never sent. Probes go through
// SessionSource.Send with Source=SYSTEM and are subject to the risk pipeline.
func (s *Service) Identify(ctx context.Context, deviceID, sessionID string) (IdentifyResult, error) {
	if _, err := s.o.Devices.Get(ctx, deviceID); err != nil {
		return IdentifyResult{}, err
	}
	w, err := s.findSession(ctx, deviceID, sessionID)
	if err != nil {
		return IdentifyResult{}, err
	}
	info := w.info() // vendor known before the restart discards live evidence
	allowed, err := s.activeAllowed(ctx, deviceID, w.adapterID)
	if err != nil {
		return IdentifyResult{}, err
	}
	if err := w.restart(); err != nil {
		return IdentifyResult{}, err
	}
	res := IdentifyResult{DeviceID: deviceID, SessionID: w.sessionID, Vendor: info.Vendor, Platform: info.Platform,
		ActiveAllowed: allowed, Probes: []ProbeResult{}}
	probes := s.o.Registry().Probes(info.Vendor, info.Platform, allowed && info.Vendor != "")
	seen := map[string]bool{}
	sent := 0
	for _, p := range probes {
		cmd := p.Command
		if !strings.HasSuffix(cmd, "\r") && !strings.HasSuffix(cmd, "\n") {
			cmd += "\r"
		}
		if seen[cmd] {
			continue
		}
		seen[cmd] = true
		pr := ProbeResult{ID: p.ID, Kind: p.Kind, Command: strings.TrimRight(p.Command, "\r\n")}
		if sent >= s.o.MaxProbes {
			pr.Status = "skipped"
			res.Probes = append(res.Probes, pr)
			continue
		}
		if sent > 0 {
			select {
			case <-ctx.Done():
				return res, ctx.Err()
			case <-s.o.Clock.After(s.o.ProbeGap):
			}
		}
		sent++
		err := s.o.Sessions.Send(ctx, w.sessionID, contracts.TXRequest{Data: []byte(cmd), Principal: principal(w.sessionID)})
		if err != nil {
			pr.Status, pr.Error = "error", err.Error()
			var ce *contracts.Error
			if errors.As(err, &ce) {
				pr.Code = string(ce.Code)
			}
		} else {
			pr.Status = "sent"
		}
		res.Probes = append(res.Probes, pr)
	}
	return res, nil
}
