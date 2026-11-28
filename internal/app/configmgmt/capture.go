package configmgmt

import (
	"context"
	"io"
	"os"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// CaptureRequest asks for the running configuration of a device.
type CaptureRequest struct {
	DeviceID  string              `json:"device_id"`
	SessionID string              `json:"session_id,omitempty"` // default: first active session for device
	Vendor    string              `json:"vendor,omitempty"`     // default: device inventory
	Platform  string              `json:"platform,omitempty"`
	Reason    Reason              `json:"reason,omitempty"` // default manual
	Principal contracts.Principal `json:"-"`
	ChangeID  string              `json:"-"`
}

// Capture runs the vendor capture procedure and stores the result.
func (s *Service) Capture(ctx context.Context, req CaptureRequest) (ConfigMeta, error) {
	if req.Reason == "" {
		req.Reason = ReasonManual
	}
	if !req.Reason.valid() || req.Reason == ReasonCandidate {
		return ConfigMeta{}, contracts.Errf(contracts.ErrInvalid, "reason must be manual, pre-change or scheduled")
	}
	t, err := s.resolve(ctx, req.DeviceID, req.SessionID, req.Vendor, req.Platform)
	if err != nil {
		return ConfigMeta{}, err
	}
	p := req.Principal
	if p.ClientID == "" {
		p.ClientID = newID("configmgmt-capture-")
	}
	term, err := openTerminal(ctx, s.d.Broker, t.session.ID, p, t.proc, Pacing{}.withDefaults(t.session.Kind))
	if err != nil {
		return ConfigMeta{}, err
	}
	defer term.Close()
	return s.captureOn(ctx, term, t, req.Reason, req.ChangeID, p)
}

// captureOn runs the capture on an already attached terminal.
func (s *Service) captureOn(ctx context.Context, term *terminal, t *target, reason Reason, changeID string, p contracts.Principal) (ConfigMeta, error) {
	to := s.cfg.Timeouts
	proc := t.proc
	if err := term.detectPrompt(ctx, to.Prompt); err != nil {
		return ConfigMeta{}, err
	}
	for _, c := range proc.Capture.PagingDisable {
		// Paging-disable failures are tolerated: the pager handler still copes.
		if _, err := term.command(ctx, c, to.Prompt); err != nil && errCode(err) != contracts.ErrInvalid {
			return ConfigMeta{}, wrapErr(contracts.ErrUnavailable, "disable paging", err)
		}
	}
	defer func() {
		for _, c := range proc.Capture.PagingRestore {
			_, _ = term.command(context.WithoutCancel(ctx), c, to.Prompt)
		}
	}()

	raw, err := os.CreateTemp(s.d.Configs.TempDir(), "capture-raw-*")
	if err != nil {
		return ConfigMeta{}, wrapErr(contracts.ErrInternal, "create temp file", err)
	}
	defer func() { raw.Close(); os.Remove(raw.Name()) }()

	term.mark()
	term.sink, term.sinkN, term.sinkMax, term.lost = raw, 0, s.cfg.MaxCaptureBytes, false
	defer func() { term.sink = nil }()
	if err := term.sendLine(ctx, proc.Capture.Command); err != nil {
		return ConfigMeta{}, err
	}
	err = term.wait(ctx, waitOpts{
		timeout: to.Capture, idle: to.Idle, settle: to.Settle,
		cond: term.atPrompt, what: "end of configuration",
	})
	term.sink = nil
	if err != nil {
		if errCode(err) == contracts.ErrResourceLimit && proc.AbortSequence != "" {
			_ = term.send(context.WithoutCancel(ctx), proc.AbortSequence)
		}
		return ConfigMeta{}, wrapErr(contracts.ErrUnavailable, "capture", err)
	}
	if term.lost {
		return ConfigMeta{}, contracts.Errf(contracts.ErrUnavailable, "capture invalid: "+term.lostMsg)
	}

	clean, err := os.CreateTemp(s.d.Configs.TempDir(), "capture-clean-*")
	if err != nil {
		return ConfigMeta{}, wrapErr(contracts.ErrInternal, "create temp file", err)
	}
	defer func() { clean.Close(); os.Remove(clean.Name()) }()
	if _, err := raw.Seek(0, io.SeekStart); err != nil {
		return ConfigMeta{}, err
	}
	res, err := Strip(raw, clean, proc, proc.Capture.Command)
	if err != nil {
		return ConfigMeta{}, wrapErr(contracts.ErrInvalid, "strip capture", err)
	}
	if err := res.validate(proc); err != nil {
		return ConfigMeta{}, err
	}
	if _, err := clean.Seek(0, io.SeekStart); err != nil {
		return ConfigMeta{}, err
	}
	meta := ConfigMeta{
		DeviceID: t.deviceID, Vendor: t.vendor, Platform: t.platform,
		Method: t.session.Kind, SessionID: t.session.ID, Reason: reason, ChangeID: changeID,
		CapturedAt: s.now(), CapturedBy: p.Name,
	}
	meta, err = s.d.Configs.Put(ctx, meta, clean)
	if err != nil {
		return meta, wrapErr(contracts.ErrInternal, "store capture", err)
	}
	s.log.Info("config captured", "device", meta.DeviceID, "id", meta.ID, "bytes", meta.Size, "reason", reason, "elapsed", time.Since(meta.CapturedAt))
	s.emit(ctx, "info", "config.captured", "configuration captured", meta.DeviceID, meta.SessionID,
		map[string]any{"config_id": meta.ID, "sha256": meta.SHA256, "reason": string(reason)})
	return meta, nil
}
