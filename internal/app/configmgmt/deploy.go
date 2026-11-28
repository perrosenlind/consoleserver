package configmgmt

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DeployRequest starts deployment of a previewed change.
type DeployRequest struct {
	ChangeID string `json:"change_id"`
	// AcknowledgeNoBackup allows deploying when the mandatory pre-change
	// backup is technically impossible. NoBackupReason is then required and
	// recorded on the change (§64).
	AcknowledgeNoBackup bool   `json:"acknowledge_no_backup,omitempty"`
	NoBackupReason      string `json:"no_backup_reason,omitempty"`
	// ApprovalID references an approved approval when the preview contained
	// approval-required commands.
	ApprovalID string `json:"approval_id,omitempty"`
	// NoRollback disables automatic rollback on failure (default: roll back).
	NoRollback bool                `json:"no_rollback,omitempty"`
	Principal  contracts.Principal `json:"-"`
}

// prepareDeploy validates a deploy request synchronously: change state,
// acknowledgement, risk/approval gating and candidate integrity.
func (s *Service) prepareDeploy(ctx context.Context, req DeployRequest) (*Change, error) {
	ch, err := s.d.Changes.Get(ctx, req.ChangeID)
	if err != nil {
		return nil, err
	}
	if ch.State != StatePreviewed {
		return nil, contracts.Errf(contracts.ErrConflict, fmt.Sprintf("change is %s, not previewed", ch.State))
	}
	if req.AcknowledgeNoBackup && strings.TrimSpace(req.NoBackupReason) == "" {
		return nil, contracts.Errf(contracts.ErrInvalid, "acknowledge_no_backup requires no_backup_reason")
	}
	if !req.AcknowledgeNoBackup && req.NoBackupReason != "" {
		return nil, contracts.Errf(contracts.ErrInvalid, "no_backup_reason given without acknowledge_no_backup")
	}
	if ch.Preview.Risk.Blocked > 0 {
		return nil, &contracts.Error{Code: contracts.ErrRiskBlocked, Message: "preview contains commands blocked by risk policy",
			Details: map[string]any{"rules": ch.Preview.Risk.Rules, "change_id": ch.ID}}
	}
	if ch.Preview.Risk.Approval > 0 {
		if err := s.checkApproval(ctx, ch, req); err != nil {
			return nil, err
		}
	}
	cand, err := s.d.Configs.Get(ctx, ch.Preview.CandidateID)
	if err != nil {
		return nil, wrapErr(contracts.ErrConflict, "candidate", err)
	}
	if cand.SHA256 != ch.Preview.CandidateSHA256 {
		return nil, contracts.Errf(contracts.ErrConflict, "candidate changed since preview; preview again")
	}
	return ch, nil
}

func (s *Service) checkApproval(ctx context.Context, ch *Change, req DeployRequest) error {
	if s.d.Approvals == nil {
		return &contracts.Error{Code: contracts.ErrApprovalRequired, Message: "preview contains approval-required commands and no approval queue is configured",
			Details: map[string]any{"rules": ch.Preview.Risk.Rules, "change_id": ch.ID}}
	}
	if req.ApprovalID != "" {
		a, err := s.d.Approvals.Get(ctx, req.ApprovalID)
		if err != nil {
			return wrapErr(contracts.ErrNotFound, "approval", err)
		}
		if id, _ := a.Context["change_id"].(string); id != ch.ID {
			return contracts.Errf(contracts.ErrInvalid, "approval does not belong to this change")
		}
		switch a.State {
		case contracts.ApprovalApproved:
			ch.ApprovalID = a.ID
			return nil
		case contracts.ApprovalPending:
			return &contracts.Error{Code: contracts.ErrApprovalRequired, Message: "approval pending", Details: map[string]any{"approval_id": a.ID}}
		default:
			return contracts.Errf(contracts.ErrRiskBlocked, "approval "+string(a.State))
		}
	}
	first := ""
	rule := ""
	if len(ch.Preview.Risk.Flagged) > 0 {
		first, rule = ch.Preview.Risk.Flagged[0].Command, ch.Preview.Risk.Flagged[0].Risk.RuleID
	}
	a, err := s.d.Approvals.Request(ctx, contracts.Approval{
		CreatedAt: s.now(), State: contracts.ApprovalPending, Source: req.Principal.Source,
		SessionID: ch.SessionID, DeviceID: ch.DeviceID, Action: "config.apply", Command: first, RuleID: rule,
		Context: map[string]any{"change_id": ch.ID, "rules": ch.Preview.Risk.Rules, "flagged": len(ch.Preview.Risk.Flagged)},
	})
	if err != nil {
		return wrapErr(contracts.ErrUnavailable, "request approval", err)
	}
	ch.ApprovalID = a.ID
	ch.event(s.now(), "warning", "approval requested", map[string]any{"approval_id": a.ID})
	_ = s.d.Changes.Update(ctx, ch)
	return &contracts.Error{Code: contracts.ErrApprovalRequired, Message: "change requires approval", Details: map[string]any{"approval_id": a.ID, "change_id": ch.ID}}
}

// deployer holds the per-run state of one change.
type deployer struct {
	s    *Service
	ch   *Change
	req  DeployRequest
	t    *target
	p    contracts.Principal
	pl   *plan
	term *terminal
}

func (d *deployer) save(ctx context.Context) {
	if err := d.s.d.Changes.Update(context.WithoutCancel(ctx), d.ch); err != nil {
		d.s.log.Error("persist change", "change", d.ch.ID, "err", err)
	}
}

// red redacts device output and commands before they are stored (§21).
func (d *deployer) red(s string) string { return d.s.d.Redactor.Redact(d.ch.Vendor, s) }

// event appends a redacted change event.
func (d *deployer) event(level, msg string, data map[string]any) {
	for k, v := range data {
		if sv, ok := v.(string); ok {
			data[k] = d.red(sv)
		}
	}
	d.ch.event(d.s.now(), level, d.red(msg), data)
}

func (d *deployer) to(ctx context.Context, st ChangeState, msg string) {
	msg = d.red(msg)
	if err := d.ch.transition(d.s.now(), st, msg); err != nil {
		d.s.log.Error("change transition", "err", err)
	}
	d.save(ctx)
	d.s.emit(ctx, severityFor(st), "config.change."+string(st), msg, d.ch.DeviceID, d.ch.SessionID, map[string]any{"change_id": d.ch.ID})
}

func severityFor(st ChangeState) string {
	switch st {
	case StateFailed, StateRollbackFailed:
		return "error"
	case StateRolledBack:
		return "warning"
	}
	return "info"
}

func (d *deployer) fail(ctx context.Context, msg string, err error) {
	if err != nil {
		msg += ": " + err.Error()
	}
	d.ch.Error = d.red(msg)
	d.to(ctx, StateFailed, msg)
}

// runDeploy executes a prepared change end to end.
func (s *Service) runDeploy(ctx context.Context, ch *Change, req DeployRequest) *Change {
	d := &deployer{s: s, ch: ch, req: req}
	d.p = contracts.Principal{Name: req.Principal.Name, Source: req.Principal.Source, Remote: req.Principal.Remote, ClientID: "configmgmt:" + ch.ID}
	if d.p.Name == "" {
		d.p.Name = ch.Principal.Name
	}
	if d.p.Source == "" {
		d.p.Source = ch.Principal.Source
	}
	d.to(ctx, StateBackingUp, "taking mandatory pre-change backup")
	var err error
	d.t, err = s.resolve(ctx, ch.DeviceID, ch.SessionID, ch.Vendor, ch.Platform)
	if err == nil {
		d.pl, err = d.t.proc.buildPlan(ch.Preview.Strategy, ch.Preview.ConfirmMinutes, ch.Preview.Save)
	}
	if err != nil {
		d.fail(ctx, "resolve target", err)
		return ch
	}
	restore, err := s.exclusiveTX(ctx, ch.SessionID, d.p)
	if err != nil {
		d.fail(ctx, "acquire exclusive TX", err)
		return ch
	}
	ch.Deploy = &DeployResult{SessionID: ch.SessionID, Method: string(d.t.session.Kind), Strategy: d.pl.Strategy, StartedAt: s.now()}
	defer func() {
		if rerr := restore(); rerr != nil {
			if ch.Deploy != nil {
				ch.Deploy.TXModeError = rerr.Error()
			}
			d.event("warning", "restoring TX mode failed: "+rerr.Error(), nil)
			d.save(ctx)
		}
	}()
	d.term, err = openTerminal(ctx, s.d.Broker, ch.SessionID, d.p, d.t.proc, ch.Preview.Pacing)
	if err != nil {
		d.fail(ctx, "attach", err)
		return ch
	}
	defer d.term.Close()

	if !d.backup(ctx) {
		return ch
	}
	d.to(ctx, StateDeploying, fmt.Sprintf("deploying with strategy %s", d.pl.Strategy))
	if err := d.deploy(ctx); err != nil {
		ch.Deploy.FinishedAt = s.now()
		ch.Deploy.Error, ch.Deploy.ErrorCode = d.red(err.Error()), string(errCode(err))
		d.fail(ctx, "deploy", err)
		d.afterFailure(ctx)
		return ch
	}
	ch.Deploy.FinishedAt = s.now()
	d.to(ctx, StateVerifying, "running post-change verification")
	ch.Verify = s.verify(ctx, d.term, ch.Preview.Verification, retryInterval)
	if !ch.Verify.OK {
		d.fail(ctx, "verification failed", nil)
		d.afterFailure(ctx)
		return ch
	}
	if err := d.runSteps(ctx, d.term, d.pl.Confirm); err != nil {
		// Verification passed but the confirming commit failed: a commit
		// confirmed reverts on its own; treat as failure and roll back.
		d.fail(ctx, "confirm", err)
		d.afterFailure(ctx)
		return ch
	}
	d.to(ctx, StateSucceeded, "change applied and verified")
	return ch
}

// backup takes the mandatory pre-change backup; false = abort.
func (d *deployer) backup(ctx context.Context) bool {
	s, ch := d.s, d.ch
	meta, err := s.captureOn(ctx, d.term, d.t, ReasonPreChange, ch.ID, d.p)
	if err != nil {
		ch.Backup.CaptureError = d.red(err.Error())
		if !d.req.AcknowledgeNoBackup {
			d.fail(ctx, "mandatory pre-change backup failed; deploy aborted (set acknowledge_no_backup with no_backup_reason to override)", err)
			return false
		}
		ch.Backup.Skipped, ch.Backup.SkipReason = true, d.req.NoBackupReason
		d.event("warning", "PRE-CHANGE BACKUP SKIPPED: "+d.req.NoBackupReason,
			map[string]any{"capture_error": err.Error(), "acknowledged_by": d.p.Name})
		s.emit(ctx, "warning", "config.backup.skipped", "deploying without pre-change backup: "+d.red(d.req.NoBackupReason), ch.DeviceID, ch.SessionID,
			map[string]any{"change_id": ch.ID, "capture_error": d.red(err.Error())})
		d.save(ctx)
	} else {
		ch.Backup.ConfigID, ch.Backup.SHA256 = meta.ID, meta.SHA256
		d.event("info", "pre-change backup stored", map[string]any{"config_id": meta.ID, "sha256": meta.SHA256})
		d.save(ctx)
	}
	if cp := d.t.proc.Deploy.Checkpoint; len(cp) > 0 && d.pl.Strategy != StrategyCommit && d.pl.Strategy != StrategyReplace {
		if err := d.runSteps(ctx, d.term, cmds("checkpoint", cp, waitPrompt)); err != nil {
			ch.Backup.CheckpointErr = d.red(err.Error())
			d.event("warning", "on-device checkpoint failed; vendor rollback unavailable", map[string]any{"error": err.Error()})
		} else {
			ch.Backup.Checkpoint = true
		}
		d.save(ctx)
	}
	return true
}

func (d *deployer) deploy(ctx context.Context) error {
	ch := d.ch
	if err := d.runSteps(ctx, d.term, d.pl.Pre); err != nil {
		return err
	}
	rc, err := d.s.d.Configs.Open(ctx, ch.Preview.CandidateID)
	if err != nil {
		return wrapErr(contracts.ErrInternal, "open candidate", err)
	}
	defer rc.Close()
	ch.Deploy.LinesTotal = ch.Preview.CandidateLines
	err = d.t.proc.forEachBody(ctx, rc, func(ln string) error {
		return d.runStep(ctx, d.term, step{Text: ln, Wait: d.pl.BodyWait, Phase: "body", Applies: d.pl.BodyApplies}, true)
	})
	if err != nil {
		return err
	}
	return d.runSteps(ctx, d.term, d.pl.Post)
}

func (d *deployer) runSteps(ctx context.Context, term *terminal, ss []step) error {
	for _, st := range ss {
		if err := d.runStep(ctx, term, st, false); err != nil {
			return err
		}
	}
	return nil
}

// runStep sends one step and records progress on the change.
func (d *deployer) runStep(ctx context.Context, term *terminal, st step, body bool) error {
	res := d.ch.Deploy
	if st.Applies && body && res != nil {
		// A line-by-line CLI may apply even a line whose echo times out or
		// that is rejected half-way: count it as applied before sending.
		res.Committed = true
	}
	var out string
	var err error
	timeout := time.Duration(term.pace.LineTimeout)
	switch {
	case st.Raw:
		term.mark()
		if err = term.sendRaw(ctx, st.Text); err == nil {
			err = term.waitPrompt(ctx, timeout)
		}
		out = term.output()
		if err == nil {
			if el, bad := term.proc.errorLine(out); bad {
				err = &contracts.Error{Code: contracts.ErrInvalid, Message: "device rejected input: " + el, Details: map[string]any{"error_line": el}}
			}
		}
	case st.Wait == waitPrompt:
		out, err = term.command(ctx, st.Text, timeout)
		if err == nil {
			err = sleepCtx(ctx, time.Duration(term.pace.LineDelay))
		}
	default:
		out, err = term.pasteLine(ctx, st.Text, st.Wait == waitEchoPrompt)
	}
	if err == nil && st.Commit && term.proc.commitOK != nil && !term.proc.commitOK.MatchString(out) {
		err = contracts.Errf(contracts.ErrInvalid, "commit did not complete: "+truncate(lastNonEmpty(out), 120))
	}
	if st.Compare && res != nil {
		res.Compare = truncate(d.s.d.Redactor.Redact(d.ch.Vendor, out), 64<<10)
	}
	if err != nil {
		if res != nil {
			res.FailedAt = d.s.d.Redactor.Redact(d.ch.Vendor, st.display())
			if ce, ok := asContractErr(err); ok {
				if el, _ := ce.Details["error_line"].(string); el != "" {
					res.ErrorLine = d.red(el)
				}
			}
		}
		return err
	}
	if body && res != nil {
		res.LinesSent++
	}
	if st.Applies && !body && res != nil {
		// Transactional commit: applied only once it succeeded.
		res.Committed = true
	}
	return nil
}

func lastNonEmpty(s string) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(ls) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(ls[i]); t != "" {
			return t
		}
	}
	return ""
}

// afterFailure leaves config mode and rolls back if anything was applied.
// It runs on an uncancellable, time-bounded context: a shutdown or cancelled
// job must not leave a half-applied device without an attempted rollback.
func (d *deployer) afterFailure(parent context.Context) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), d.s.cfg.RollbackTimeout)
	defer cancel()
	ch := d.ch
	applied := ch.Deploy != nil && ch.Deploy.Committed
	if !applied {
		// Nothing reached the device configuration: just clean up.
		if err := d.runSteps(ctx, d.term, d.pl.Discard); err != nil {
			d.event("warning", "cleanup after failure: "+err.Error(), nil)
		} else if len(d.pl.Discard) > 0 {
			d.event("info", "nothing was applied; uncommitted input discarded", nil)
		}
		d.save(ctx)
		return
	}
	if d.req.NoRollback {
		d.event("warning", "automatic rollback disabled by request; device left as is", nil)
		d.save(ctx)
		return
	}
	d.rollback(ctx)
}

// rollbackSession picks the most reliable path: an active serial session of
// the device, else the deploy session.
func (d *deployer) rollbackSession(ctx context.Context) contracts.Session {
	if d.s.d.Sessions != nil {
		if ss, err := d.s.d.Sessions.SessionsForDevice(ctx, d.ch.DeviceID); err == nil {
			for _, x := range ss {
				if x.Kind == contracts.KindSerial && x.State == contracts.SessionActive {
					return x
				}
			}
		}
	}
	return d.t.session
}

func (d *deployer) rollback(ctx context.Context) {
	s, ch := d.s, d.ch
	d.to(ctx, StateRollingBack, "rolling back to pre-change configuration")
	rb := &RollbackResult{}
	ch.Rollback = rb
	done := func(ok bool, msg string) {
		rb.OK, rb.Message = ok, d.red(msg)
		if ok {
			d.to(ctx, StateRolledBack, msg)
		} else {
			d.to(ctx, StateRollbackFailed, msg)
		}
	}
	proc := d.t.proc
	vendorOK := len(proc.Rollback.Commands) > 0 && (!proc.Rollback.RequiresCheckpoint || ch.Backup.Checkpoint)
	if !vendorOK && ch.Backup.ConfigID == "" {
		rb.Path = "none"
		done(false, "no pre-change backup and no native rollback available: manual recovery required")
		return
	}
	sess := d.rollbackSession(ctx)
	rb.SessionID, rb.Method = sess.ID, string(sess.Kind)
	term := d.term
	if sess.ID != d.t.session.ID {
		restore, err := s.exclusiveTX(ctx, sess.ID, d.p)
		if err != nil {
			rb.Path = "none"
			done(false, "rollback session: "+err.Error())
			return
		}
		defer func() { _ = restore() }()
		term, err = openTerminal(ctx, s.d.Broker, sess.ID, d.p, proc, Pacing{}.withDefaults(sess.Kind))
		if err != nil {
			rb.Path = "none"
			done(false, "rollback attach: "+err.Error())
			return
		}
		defer term.Close()
		d.event("info", "rolling back via "+string(sess.Kind)+" session "+sess.ID, nil)
	} else if err := d.runSteps(ctx, term, d.pl.Discard); err != nil {
		d.event("warning", "leaving config mode before rollback: "+err.Error(), nil)
	}
	if err := term.detectPrompt(ctx, s.cfg.Timeouts.Prompt); err != nil {
		done(false, "rollback: "+err.Error())
		return
	}
	var err error
	if vendorOK {
		rb.Path = "vendor"
		err = d.rollbackVendor(ctx, term, rb)
	} else {
		rb.Path, rb.ConfigID = "generic", ch.Backup.ConfigID
		err = d.rollbackGeneric(ctx, term, rb)
	}
	if err != nil {
		done(false, "rollback ("+rb.Path+") failed: "+err.Error())
		return
	}
	rb.Verify = s.verify(ctx, term, []Check{{Type: CheckPrompt}}, retryInterval)
	if !rb.Verify.OK {
		done(false, "rollback sent but the CLI prompt did not return")
		return
	}
	done(true, "rolled back via "+rb.Path+" path on "+rb.Method+" session "+rb.SessionID)
}

func (d *deployer) rollbackVendor(ctx context.Context, term *terminal, rb *RollbackResult) error {
	proc := d.t.proc
	var all strings.Builder
	for _, c := range proc.Rollback.Commands {
		rb.Commands = append(rb.Commands, d.s.d.Redactor.Redact(d.ch.Vendor, c))
		out, err := term.command(ctx, c, max(time.Duration(term.pace.LineTimeout), d.s.cfg.Timeouts.Prompt))
		all.WriteString(out)
		if err != nil {
			return err
		}
	}
	if proc.rollbackOK != nil && !proc.rollbackOK.MatchString(all.String()) {
		return fmt.Errorf("rollback output did not confirm success: %q", truncate(lastNonEmpty(all.String()), 120))
	}
	return nil
}

func (d *deployer) rollbackGeneric(ctx context.Context, term *terminal, rb *RollbackResult) error {
	proc := d.t.proc
	pl, err := proc.buildPlan(rollbackStrategy(proc), d.ch.Preview.ConfirmMinutes, false)
	if err != nil {
		return err
	}
	rc, err := d.s.d.Configs.Open(ctx, d.ch.Backup.ConfigID)
	if err != nil {
		return err
	}
	defer rc.Close()
	// Rollback progress is tracked on a scratch result so the deploy record
	// keeps describing the deploy.
	saved := d.ch.Deploy
	d.ch.Deploy = &DeployResult{}
	defer func() { d.ch.Deploy = saved }()
	record := func(st step) {
		if len(rb.Commands) < 200 {
			rb.Commands = append(rb.Commands, d.s.d.Redactor.Redact(d.ch.Vendor, st.display()))
		}
	}
	for _, st := range pl.Pre {
		record(st)
	}
	if err := d.runSteps(ctx, term, pl.Pre); err != nil {
		return err
	}
	err = proc.forEachBody(ctx, rc, func(ln string) error {
		st := step{Text: ln, Wait: pl.BodyWait, Phase: "rollback"}
		record(st)
		return d.runStep(ctx, term, st, true)
	})
	if err != nil {
		return err
	}
	for _, group := range [][]step{pl.Post, pl.Confirm} {
		for _, st := range group {
			record(st)
		}
		if err := d.runSteps(ctx, term, group); err != nil {
			return err
		}
	}
	return nil
}
