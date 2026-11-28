package configmgmt

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// PreviewRequest asks for a change preview (§65). Exactly one of ConfigID or
// Content names the candidate.
type PreviewRequest struct {
	DeviceID       string              `json:"device_id"`
	SessionID      string              `json:"session_id,omitempty"`
	Vendor         string              `json:"vendor,omitempty"`
	Platform       string              `json:"platform,omitempty"`
	ConfigID       string              `json:"config_id,omitempty"`
	Content        string              `json:"content,omitempty"`
	Strategy       Strategy            `json:"strategy,omitempty"`
	ConfirmMinutes int                 `json:"confirm_minutes,omitempty"`
	Pacing         *Pacing             `json:"pacing,omitempty"`
	Verification   []Check             `json:"verification,omitempty"`
	Save           bool                `json:"save,omitempty"` // persist (e.g. write memory) after success
	Principal      contracts.Principal `json:"-"`
}

// PreviewCommand is one command that will be sent.
type PreviewCommand struct {
	Index   int          `json:"index"`
	Phase   string       `json:"phase"`
	Command string       `json:"command"` // redacted
	Risk    RiskDecision `json:"risk"`
}

// RiskSummary aggregates per-command risk.
type RiskSummary struct {
	Highest  contracts.RiskAction `json:"highest"`
	Blocked  int                  `json:"blocked"`
	Approval int                  `json:"approval"`
	Rules    []string             `json:"rules,omitempty"`
	Flagged  []PreviewCommand     `json:"flagged,omitempty"` // every non-allow command (bounded)
}

// Preview is what will happen (§65).
type Preview struct {
	DeviceID          string             `json:"device_id"`
	Vendor            string             `json:"vendor"`
	Platform          string             `json:"platform,omitempty"`
	SessionID         string             `json:"session_id"`
	Method            string             `json:"method"`
	Target            string             `json:"target"`
	Strategy          Strategy           `json:"strategy"`
	Operation         string             `json:"operation"`
	CandidateID       string             `json:"candidate_id"`
	CandidateSHA256   string             `json:"candidate_sha256"`
	CandidateLines    int                `json:"candidate_lines"`
	BaseConfigID      string             `json:"base_config_id,omitempty"`
	BaseCapturedAt    *time.Time         `json:"base_captured_at,omitempty"`
	Diff              DiffResult         `json:"diff"`
	AlreadyPresent    int                `json:"already_present,omitempty"`
	Commands          []PreviewCommand   `json:"commands"`
	CommandsTotal     int                `json:"commands_total"`
	CommandsTruncated bool               `json:"commands_truncated,omitempty"`
	Risk              RiskSummary        `json:"risk"`
	EstimatedDuration contracts.Duration `json:"estimated_duration"`
	ConfirmMinutes    int                `json:"confirm_minutes,omitempty"`
	Pacing            Pacing             `json:"pacing"`
	Verification      []Check            `json:"verification"`
	Save              bool               `json:"save,omitempty"`
	Warnings          []string           `json:"warnings,omitempty"`
	GeneratedAt       time.Time          `json:"generated_at"`
}

const maxFlagged = 200

// Preview stores the candidate, builds the preview and creates a change
// record in state "previewed".
func (s *Service) Preview(ctx context.Context, req PreviewRequest) (*Change, error) {
	if (req.ConfigID == "") == (req.Content == "") {
		return nil, contracts.Errf(contracts.ErrInvalid, "exactly one of config_id or content is required")
	}
	if int64(len(req.Content)) > s.cfg.MaxCandidateBytes {
		return nil, contracts.Errf(contracts.ErrResourceLimit, "candidate too large")
	}
	t, err := s.resolve(ctx, req.DeviceID, req.SessionID, req.Vendor, req.Platform)
	if err != nil {
		return nil, err
	}
	strategy := req.Strategy
	if strategy == "" {
		strategy = t.proc.Deploy.DefaultStrategy
	}
	pl, err := t.proc.buildPlan(strategy, req.ConfirmMinutes, req.Save)
	if err != nil {
		return nil, err
	}
	for _, c := range req.Verification {
		if err := c.validate(); err != nil {
			return nil, err
		}
	}
	verification := req.Verification
	if len(verification) == 0 {
		verification = []Check{{Type: CheckPrompt}}
	}
	ch := &Change{
		ID: newID("chg_"), DeviceID: t.deviceID, Vendor: t.vendor, Platform: t.platform,
		SessionID: t.session.ID, Principal: req.Principal, State: StatePreviewed,
		CreatedAt: s.now(), UpdatedAt: s.now(),
	}

	// Candidate: store inline content, or reference an existing config.
	var cand ConfigMeta
	if req.Content != "" {
		cand, err = s.d.Configs.Put(ctx, ConfigMeta{
			DeviceID: t.deviceID, Vendor: t.vendor, Platform: t.platform, Method: "upload",
			Reason: ReasonCandidate, ChangeID: ch.ID, CapturedAt: s.now(), CapturedBy: req.Principal.Name,
		}, strings.NewReader(req.Content))
	} else {
		cand, err = s.d.Configs.Get(ctx, req.ConfigID)
		if err == nil && cand.Size > s.cfg.MaxCandidateBytes {
			err = contracts.Errf(contracts.ErrResourceLimit, "candidate too large")
		}
	}
	if err != nil {
		return nil, wrapErr(contracts.ErrInternal, "candidate", err)
	}

	pace := Pacing{}
	if req.Pacing != nil {
		pace = *req.Pacing
	}
	pace = pace.withDefaults(t.session.Kind)
	pv := Preview{
		DeviceID: t.deviceID, Vendor: t.vendor, Platform: t.platform, SessionID: t.session.ID,
		Method: string(t.session.Kind), Target: targetName(t), Strategy: pl.Strategy,
		CandidateID: cand.ID, CandidateSHA256: cand.SHA256, Pacing: pace, Verification: verification,
		Save: req.Save, GeneratedAt: s.now(), Commands: []PreviewCommand{},
	}
	if pl.Strategy == StrategyCommit || pl.Strategy == StrategyReplace {
		pv.ConfirmMinutes = req.ConfirmMinutes
		if pv.ConfirmMinutes <= 0 {
			pv.ConfirmMinutes = max(t.proc.Deploy.ConfirmMinutes, 5)
		}
	}

	// Diff vs latest capture.
	base, berr := s.d.Configs.Latest(ctx, t.deviceID)
	var baseSet map[uint64]struct{}
	if berr == nil {
		pv.BaseConfigID = base.ID
		at := base.CapturedAt
		pv.BaseCapturedAt = &at
		if err := s.diffWithBase(ctx, &pv, base, cand); err != nil {
			pv.Warnings = append(pv.Warnings, "diff failed: "+err.Error())
		}
		baseSet = s.lineSet(ctx, base.ID)
	} else {
		pv.Warnings = append(pv.Warnings, "no previous capture of this device: diff unavailable (a pre-change backup will still be taken)")
	}

	// Commands + risk.
	idx := 0
	add := func(st step) error {
		cmd := s.d.Redactor.Redact(t.vendor, st.display())
		dec, err := s.d.Risk.Evaluate(ctx, RiskInput{DeviceID: t.deviceID, Vendor: t.vendor, SessionID: t.session.ID, Source: req.Principal.Source, Command: st.Text})
		if err != nil {
			return wrapErr(contracts.ErrUnavailable, "risk evaluation", err)
		}
		if dec.Action == "" {
			dec.Action = contracts.RiskAllow
		}
		pc := PreviewCommand{Index: idx, Phase: st.Phase, Command: cmd, Risk: dec}
		idx++
		pv.CommandsTotal++
		if len(pv.Commands) < s.cfg.PreviewCommandLimit {
			pv.Commands = append(pv.Commands, pc)
		} else {
			pv.CommandsTruncated = true
		}
		pv.Risk.add(pc)
		return nil
	}
	var bodyBytes int64
	for _, st := range pl.Pre {
		if err := add(st); err != nil {
			return nil, err
		}
	}
	rc, err := s.d.Configs.Open(ctx, cand.ID)
	if err != nil {
		return nil, wrapErr(contracts.ErrInternal, "open candidate", err)
	}
	err = t.proc.forEachBody(ctx, rc, func(ln string) error {
		pv.CandidateLines++
		bodyBytes += int64(len(ln)) + 1
		if baseSet != nil {
			if _, ok := baseSet[lineHash(strings.TrimSpace(ln))]; ok {
				pv.AlreadyPresent++
			}
		}
		return add(step{Text: ln, Wait: pl.BodyWait, Phase: "body"})
	})
	rc.Close()
	if err != nil {
		return nil, err
	}
	for _, group := range [][]step{pl.Post, pl.Confirm} {
		for _, st := range group {
			if err := add(st); err != nil {
				return nil, err
			}
		}
	}
	if pv.CandidateLines == 0 {
		return nil, contracts.Errf(contracts.ErrInvalid, "candidate contains no commands")
	}
	if pv.Risk.Highest == "" {
		pv.Risk.Highest = contracts.RiskAllow
	}
	pv.Operation = operationText(t, pl, &pv)
	if pl.Strategy == StrategyPaste || pl.Strategy == StrategyMerge {
		pv.Warnings = append(pv.Warnings, "additive strategy: lines shown as removed in the diff are not removed from the device")
	}
	if len(t.proc.Rollback.Commands) == 0 {
		pv.Warnings = append(pv.Warnings, "no native rollback for this vendor: rollback re-applies the pre-change backup with "+string(rollbackStrategy(t.proc))+" (best effort)")
	}
	pv.EstimatedDuration = contracts.Duration(s.estimate(t, pl, pv, bodyBytes, base.Size))
	ch.Preview = pv
	ch.event(s.now(), "info", "change previewed", map[string]any{"strategy": string(pl.Strategy), "commands": pv.CommandsTotal, "risk": string(pv.Risk.Highest)})
	if err := s.d.Changes.Create(ctx, ch); err != nil {
		return nil, wrapErr(contracts.ErrInternal, "store change", err)
	}
	return ch, nil
}

func (r *RiskSummary) add(pc PreviewCommand) {
	switch pc.Risk.Action {
	case contracts.RiskBlock:
		r.Blocked++
		r.Highest = contracts.RiskBlock
	case contracts.RiskApproval, contracts.RiskConfirm:
		r.Approval++
		if r.Highest != contracts.RiskBlock {
			r.Highest = contracts.RiskApproval
		}
	default:
		if r.Highest == "" {
			r.Highest = contracts.RiskAllow
		}
		return
	}
	if pc.Risk.RuleID != "" {
		found := false
		for _, x := range r.Rules {
			if x == pc.Risk.RuleID {
				found = true
				break
			}
		}
		if !found && len(r.Rules) < maxFlagged {
			r.Rules = append(r.Rules, pc.Risk.RuleID)
		}
	}
	if len(r.Flagged) < maxFlagged {
		r.Flagged = append(r.Flagged, pc)
	}
}

func targetName(t *target) string {
	name := t.deviceID
	if t.session.Title != "" {
		name += " (" + t.session.Title + ")"
	}
	return fmt.Sprintf("%s via %s session %s", name, t.session.Kind, t.session.ID)
}

func rollbackStrategy(c *compiled) Strategy {
	if c.Rollback.GenericStrategy != "" {
		return c.Rollback.GenericStrategy
	}
	return c.Deploy.DefaultStrategy
}

func operationText(t *target, pl *plan, pv *Preview) string {
	var op string
	switch pl.Strategy {
	case StrategyPaste:
		op = fmt.Sprintf("paste %d configuration lines into the CLI", pv.CandidateLines)
	case StrategyMerge:
		op = fmt.Sprintf("merge %d lines into the running configuration (config mode)", pv.CandidateLines)
	case StrategyCommit:
		op = fmt.Sprintf("load-merge %d lines into a private candidate, show the comparison, then commit confirmed %d (auto-reverts unless confirmed after verification)", pv.CandidateLines, pv.ConfirmMinutes)
	case StrategyReplace:
		op = fmt.Sprintf("replace the whole configuration with %d lines (load override), then commit confirmed %d", pv.CandidateLines, pv.ConfirmMinutes)
	}
	if pv.AlreadyPresent > 0 {
		op += fmt.Sprintf("; %d of these lines are already present in the last capture", pv.AlreadyPresent)
	}
	return fmt.Sprintf("%s on %s %s; mandatory pre-change backup first, then %d verification check(s)", op, t.vendor, t.deviceID, len(pv.Verification))
}

func (s *Service) diffWithBase(ctx context.Context, pv *Preview, base, cand ConfigMeta) error {
	a, err := s.d.Configs.Open(ctx, base.ID)
	if err != nil {
		return err
	}
	defer a.Close()
	b, err := s.d.Configs.Open(ctx, cand.ID)
	if err != nil {
		return err
	}
	defer b.Close()
	d, err := s.d.Differ.Diff(ctx, base.ID, a, cand.ID, b)
	if err != nil {
		return err
	}
	d.Unified = s.d.Redactor.Redact(pv.Vendor, d.Unified)
	pv.Diff = d
	return nil
}

// lineSet hashes the trimmed lines of a stored config (bounded by the
// capture cap); used to count already-present candidate lines.
func (s *Service) lineSet(ctx context.Context, id string) map[uint64]struct{} {
	rc, err := s.d.Configs.Open(ctx, id)
	if err != nil {
		return nil
	}
	defer rc.Close()
	set := map[uint64]struct{}{}
	lines, big, err := readLinesLimited(rc, s.cfg.MaxCaptureBytes)
	if err != nil || big {
		return nil
	}
	for _, l := range lines {
		set[lineHash(strings.TrimSpace(l))] = struct{}{}
	}
	return set
}

// estimate approximates the wall-clock duration of backup + deploy + verify.
func (s *Service) estimate(t *target, pl *plan, pv Preview, bodyBytes, baseBytes int64) time.Duration {
	perLine := 30 * time.Millisecond
	var byteTime func(n int64) time.Duration
	if t.session.Kind == contracts.KindSerial {
		cps := int64(s.cfg.DefaultSerialBaud / 10)
		byteTime = func(n int64) time.Duration { return time.Duration(n * int64(time.Second) / max(cps, 1)) }
		perLine = 80 * time.Millisecond
	} else {
		byteTime = func(n int64) time.Duration { return time.Duration(n) * time.Microsecond }
	}
	if baseBytes <= 0 {
		baseBytes = bodyBytes
	}
	backup := 5*time.Second + byteTime(baseBytes)
	lines := int64(pv.CommandsTotal)
	deploy := byteTime(bodyBytes*2) + time.Duration(lines)*(perLine+time.Duration(pv.Pacing.LineDelay))
	if pv.Pacing.ChunkSize > 0 && pv.Pacing.CharDelay > 0 {
		chunks := bodyBytes / int64(pv.Pacing.ChunkSize)
		deploy += time.Duration(chunks) * time.Duration(pv.Pacing.CharDelay)
	}
	if pl.Strategy == StrategyCommit || pl.Strategy == StrategyReplace {
		deploy += 15 * time.Second // commit
	}
	verify := time.Duration(0)
	for _, c := range pv.Verification {
		verify += c.estimate()
	}
	return (backup + deploy + verify).Round(time.Second)
}
