package vendorapi

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/mcp"
)

// MCPTools returns the vendor tool group: cli_library_search, autocomplete
// and fingerprint_device (docs/07-mcp.md §4.7).
func (s *Service) MCPTools() mcp.ToolProvider {
	t, f := true, false
	ro := &mcp.ToolAnnotations{ReadOnlyHint: &t, OpenWorldHint: &f}
	return mcp.ToolsFunc(func() []mcp.Tool {
		return []mcp.Tool{
			{
				Name: "cli_library_search", Title: "Search CLI library",
				Description: "Search the offline vendor CLI library for commands matching a task description (e.g. \"packet capture\"). Returns command templates, descriptions, mode and risk. Sends nothing to any device.",
				InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["query"],"properties":{` +
					`"query":{"type":"string","minLength":1,"maxLength":1024},"device_id":{"type":"string"},"vendor":{"type":"string"},"platform":{"type":"string"},` +
					`"limit":{"type":"integer","minimum":1,"maximum":100,"default":10}}}`),
				Annotations: ro, Handler: s.mcpSearch,
			},
			{
				Name: "autocomplete", Title: "Autocomplete CLI line",
				Description: "Suggest completions for the last token of a CLI line using the vendor library of a session's device, a device, or a vendor id.",
				InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["line"],"properties":{` +
					`"line":{"type":"string","maxLength":4096},"session_id":{"type":"string"},"device_id":{"type":"string"},"vendor":{"type":"string"},"platform":{"type":"string"}}}`),
				Annotations: ro, Handler: s.mcpComplete,
			},
			{
				Name: "fingerprint_device", Title: "Fingerprint device",
				Description: "Identify the vendor, platform and inventory (hostname, model, serial, version, HA role) of the device on a session from its recent output and store new values. " +
					"Fields that are locked or set manually are reported in not_applied. probe=true sends the profile's passive probe (Enter); active=true also sends read-only show commands. Probes pass the normal TX policy.",
				InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{` +
					`"session_id":{"type":"string","minLength":1},"device_id":{"type":"string"},"probe":{"type":"boolean","default":false},"active":{"type":"boolean","default":false},"dry_run":{"type":"boolean","default":false}}}`),
				Annotations: &mcp.ToolAnnotations{ReadOnlyHint: &f, DestructiveHint: &f, IdempotentHint: &t, OpenWorldHint: &t},
				Handler:     s.mcpFingerprint,
			},
		}
	})
}

func (s *Service) mcpSearch(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var in struct {
		Query    string `json:"query"`
		DeviceID string `json:"device_id"`
		Vendor   string `json:"vendor"`
		Platform string `json:"platform"`
		Limit    int    `json:"limit"`
	}
	if err := mcp.DecodeArgs(c.Args, &in); err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Query) == "" {
		return nil, mcp.InvalidParams("query required")
	}
	if in.Limit <= 0 {
		in.Limit = 10
	}
	res, err := s.Search(ctx, SearchRequest{Query: in.Query, Vendor: in.Vendor, Platform: in.Platform, DeviceID: in.DeviceID, Limit: in.Limit})
	if err != nil {
		return mcp.ErrorResult(err, nil), nil
	}
	var b strings.Builder
	for _, r := range res {
		fmt.Fprintf(&b, "[%s] %s — %s (risk %s)\n", r.Vendor, r.Command.Template, r.Command.Description, r.Command.Risk)
	}
	if len(res) == 0 {
		b.WriteString("no matching commands")
	}
	return mcp.TextResult(b.String(), map[string]any{"results": res}), nil
}

func (s *Service) mcpComplete(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var in CompleteRequest
	if err := mcp.DecodeArgs(c.Args, &in); err != nil {
		return nil, err
	}
	res, err := s.Complete(ctx, in)
	if err != nil {
		return mcp.ErrorResult(err, nil), nil
	}
	texts := make([]string, len(res))
	for i, r := range res {
		texts[i] = r.Text
	}
	return mcp.TextResult(strings.Join(texts, "\n"), map[string]any{"suggestions": res}), nil
}

func (s *Service) mcpFingerprint(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var in struct {
		SessionID string `json:"session_id"`
		DeviceID  string `json:"device_id"`
		Probe     bool   `json:"probe"`
		Active    bool   `json:"active"`
		DryRun    bool   `json:"dry_run"`
	}
	if err := mcp.DecodeArgs(c.Args, &in); err != nil {
		return nil, err
	}
	if in.SessionID == "" {
		return nil, mcp.InvalidParams("session_id required")
	}
	res, err := s.Fingerprint(ctx, in.DeviceID, FingerprintRequest{SessionID: in.SessionID, Probe: in.Probe, Active: in.Active, DryRun: in.DryRun}, c.Principal)
	if err != nil {
		return mcp.ErrorResult(err, nil), nil
	}
	txt := fmt.Sprintf("vendor %q platform %q (confidence %.2f); applied %v; not applied (locked/manual) %v",
		res.Result.Vendor, res.Result.Platform, res.Result.Confidence, res.Applied, res.NotApplied)
	return mcp.TextResult(txt, res), nil
}
