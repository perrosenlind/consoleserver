package riskapi

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const mcpMaxList = 200

// MCPTools returns the read-only approval tools (tool group approvals_read):
// list_approvals and get_approval. Deciding approvals is never exposed
// through MCP (ADR-024).
func (s *Service) MCPTools() mcp.ToolProvider {
	t, f := true, false
	ro := &mcp.ToolAnnotations{ReadOnlyHint: &t, OpenWorldHint: &f}
	return mcp.ToolsFunc(func() []mcp.Tool {
		return []mcp.Tool{
			{
				Name: "list_approvals", Title: "List approvals",
				Description: "List approval requests (risky commands/actions waiting for a human), oldest first. Commands are redacted. Read-only: approvals can only be decided in the Web UI or REST API.",
				InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{` +
					`"state":{"type":"string","enum":["pending","approved","denied","expired"]},` +
					`"source":{"type":"string"},"device_id":{"type":"string"},"session_id":{"type":"string"},` +
					`"limit":{"type":"integer","minimum":1,"maximum":200,"default":50}}}`),
				Annotations: ro, Handler: s.mcpList,
			},
			{
				Name: "get_approval", Title: "Get approval",
				Description: "Get one approval request by id (state, rule, redacted command, decided_by).",
				InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["approval_id"],"properties":{"approval_id":{"type":"string","minLength":1}}}`),
				Annotations: ro, Handler: s.mcpGet,
			},
		}
	})
}

func (s *Service) mcpList(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var in struct {
		State     contracts.ApprovalState `json:"state"`
		Source    contracts.Source        `json:"source"`
		DeviceID  string                  `json:"device_id"`
		SessionID string                  `json:"session_id"`
		Limit     int                     `json:"limit"`
	}
	if err := mcp.DecodeArgs(c.Args, &in); err != nil {
		return nil, err
	}
	if in.Limit <= 0 {
		in.Limit = 50
	}
	in.Limit = min(in.Limit, mcpMaxList)
	as, err := s.ListApprovals(ctx, risk.ListFilter{State: in.State, Source: in.Source, SessionID: in.SessionID, Limit: in.Limit}, in.DeviceID)
	if err != nil {
		return mcp.ErrorResult(err, nil), nil
	}
	return mcp.TextResult(fmt.Sprintf("%d approval(s)", len(as)), map[string]any{"approvals": as}), nil
}

func (s *Service) mcpGet(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var in struct {
		ID string `json:"approval_id"`
	}
	if err := mcp.DecodeArgs(c.Args, &in); err != nil {
		return nil, err
	}
	if in.ID == "" {
		return nil, mcp.InvalidParams("approval_id required")
	}
	a, err := s.store.Get(ctx, in.ID)
	if err != nil {
		return mcp.ErrorResult(err, nil), nil
	}
	return mcp.TextResult(fmt.Sprintf("approval %s: %s %s (%s)", a.ID, a.State, a.Action, a.RuleID), a), nil
}
