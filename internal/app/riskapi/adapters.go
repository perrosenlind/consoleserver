package riskapi

import (
	"context"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/configmgmt"
	"github.com/perrosenlind/consoleserver/internal/app/redact"
	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// NewWorkflowRisk adapts the service to workflow.RiskEvaluator: every rule
// matching any line of command (source WORKFLOW).
func NewWorkflowRisk(s *Service) workflow.RiskEvaluator { return workflowRisk{s} }

type workflowRisk struct{ s *Service }

func (w workflowRisk) Evaluate(command, vendor, deviceID string) []workflow.RiskMatch {
	t := risk.Target{Vendor: vendor, Device: deviceID}
	seen := map[string]bool{}
	out := []workflow.RiskMatch{}
	for _, ln := range splitLines(command) {
		for _, m := range w.s.Matches(risk.MatchLine, ln, t, contracts.SourceWorkflow) {
			if !seen[m.RuleID] {
				seen[m.RuleID] = true
				out = append(out, workflow.RiskMatch{RuleID: m.RuleID, Name: m.Name, Action: m.Action})
			}
		}
	}
	return out
}

// NewConfigRisk adapts the service to configmgmt.RiskEvaluator (windows and
// pre-authorizations applied).
func NewConfigRisk(s *Service) configmgmt.RiskEvaluator { return configRisk{s} }

type configRisk struct{ s *Service }

func (c configRisk) Evaluate(ctx context.Context, in configmgmt.RiskInput) (configmgmt.RiskDecision, error) {
	t, err := c.s.Target(ctx, in.SessionID, in.DeviceID)
	if err != nil {
		return configmgmt.RiskDecision{}, err
	}
	if in.Vendor != "" {
		t.Vendor = in.Vendor
	}
	if t.Device == "" {
		t.Device = in.DeviceID
	}
	src := in.Source
	if src == "" {
		src = contracts.SourceREST
	}
	best := risk.Decision{}
	for i, ln := range splitLines(in.Command) {
		d := c.s.engine.Evaluate(risk.Input{Kind: risk.MatchLine, Text: ln, Principal: contracts.Principal{Source: src}, Target: t})
		if i == 0 || d.Verdict.Rank() > best.Verdict.Rank() {
			best = d
		}
	}
	if best.Verdict == risk.NeedsConfirm {
		best.Verdict = risk.NeedsApproval // config deploys are automation: no in-pane confirmation
	}
	return configmgmt.RiskDecision{Action: actionOf(best.Verdict), RuleID: best.RuleID, Reason: best.Reason}, nil
}

// NewConfigApprovals adapts the approval store to configmgmt.Approvals.
func NewConfigApprovals(s *Service) configmgmt.Approvals { return configApprovals{s} }

type configApprovals struct{ s *Service }

func (c configApprovals) Request(ctx context.Context, a contracts.Approval) (contracts.Approval, error) {
	return c.s.store.Create(ctx, a)
}

func (c configApprovals) Get(ctx context.Context, id string) (contracts.Approval, error) {
	return c.s.store.Get(ctx, id)
}

// NewConfigRedactor adapts the compiled redaction rules to
// configmgmt.Redactor.
func NewConfigRedactor(s *Service) configmgmt.Redactor { return configRedactor{s} }

type configRedactor struct{ s *Service }

func (c configRedactor) Redact(vendor, text string) string {
	return c.s.RedactText(text, redact.Target{Vendor: vendor})
}

// NewWorkflowApprovals adapts the approval store to workflow.ApprovalGate.
func NewWorkflowApprovals(s *Service) workflow.ApprovalGate { return workflowApprovals{s} }

type workflowApprovals struct{ s *Service }

// RuleWorkflowApproval is the RuleID of approvals filed by workflow steps.
const RuleWorkflowApproval = "workflow.approval"

func (g workflowApprovals) RequestApproval(ctx context.Context, req workflow.ApprovalRequest) (string, error) {
	c := map[string]any{"run_id": req.RunID, "step_id": req.StepID, "workflow_id": req.WorkflowID}
	if req.Message != "" {
		c["message"] = req.Message
	}
	for k, v := range req.Context {
		if _, dup := c[k]; !dup {
			c[k] = v
		}
	}
	action := req.Action
	if action == "" {
		action = RuleWorkflowApproval
	}
	a := contracts.Approval{Source: contracts.SourceWorkflow, DeviceID: req.DeviceID, Action: action,
		Command: req.Message, RuleID: RuleWorkflowApproval, Context: c}
	if req.ExpiresIn > 0 {
		a.ExpiresAt = time.Now().Add(req.ExpiresIn)
	}
	a, err := g.s.store.Create(ctx, a)
	return a.ID, err
}

func (g workflowApprovals) WaitApproval(ctx context.Context, id string) (contracts.ApprovalState, error) {
	a, err := g.s.store.Wait(ctx, id)
	return a.State, err
}
