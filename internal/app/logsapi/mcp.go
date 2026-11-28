package logsapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/logsearch"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// MCP search_logs bounds (docs/07-mcp.md §4.3).
const (
	mcpDefResults = 50
	mcpMaxResults = 200
	mcpDefContext = 2
	mcpMaxQuery   = 1024
)

// MCPTools returns the search_logs and replay_meta tools. search_logs runs
// through the same Searcher (and Limiter) as POST /api/v1/search.
func (s *Service) MCPTools() mcp.ToolProvider {
	return mcp.ToolsFunc(func() []mcp.Tool {
		ro := &mcp.ToolAnnotations{ReadOnlyHint: ptr(true), OpenWorldHint: ptr(false)}
		return []mcp.Tool{
			{
				Name: "search_logs", Title: "Search console logs",
				Description: "Search stored console session logs (ANSI-stripped lines) with plain text or RE2 regex and optional presets " +
					"(ipv4, ipv6, mac, interface, error, serial). Bounded: at most 200 hits per call; continue with cursor.",
				InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{` +
					`"query":{"type":"string","maxLength":1024,"description":"Text, or RE2 regex when regex=true"},` +
					`"regex":{"type":"boolean","default":false},` +
					`"case_insensitive":{"type":"boolean","default":true},` +
					`"presets":{"type":"array","items":{"type":"string","enum":["ipv4","ipv6","mac","interface","error","serial"]},"maxItems":6},` +
					`"session_id":{"type":"string"},"device_id":{"type":"string"},"adapter_id":{"type":"string"},` +
					`"since":{"type":"string","format":"date-time"},"until":{"type":"string","format":"date-time"},` +
					`"max_results":{"type":"integer","minimum":1,"maximum":200,"default":50},` +
					`"context_lines":{"type":"integer","minimum":0,"maximum":10,"default":2},` +
					`"cursor":{"type":"string","description":"next_cursor of the previous call (same query)"}}}`),
				Annotations: ro, Handler: s.mcpSearch,
			},
			{
				Name: "replay_meta", Title: "Session recording metadata",
				Description: "Metadata of a stored session recording: start, end, duration, size, segments and bookmarks with offsets.",
				InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{` +
					`"session_id":{"type":"string","minLength":1}}}`),
				Annotations: ro, Handler: s.mcpReplayMeta,
			},
		}
	})
}

func ptr[T any](v T) *T { return &v }

type mcpSearchArgs struct {
	Query           string    `json:"query"`
	Regex           bool      `json:"regex"`
	CaseInsensitive *bool     `json:"case_insensitive"`
	Presets         []string  `json:"presets"`
	SessionID       string    `json:"session_id"`
	DeviceID        string    `json:"device_id"`
	AdapterID       string    `json:"adapter_id"`
	Since           time.Time `json:"since"`
	Until           time.Time `json:"until"`
	MaxResults      *int      `json:"max_results"`
	ContextLines    *int      `json:"context_lines"`
	Cursor          string    `json:"cursor"`
}

func (a mcpSearchArgs) query() (logsearch.Query, error) {
	q := logsearch.Query{Query: a.Query, Regex: a.Regex, CaseInsensitive: true, Presets: a.Presets,
		MaxResults: mcpDefResults, Context: mcpDefContext, Cursor: a.Cursor}
	if a.CaseInsensitive != nil {
		q.CaseInsensitive = *a.CaseInsensitive
	}
	if a.MaxResults != nil {
		if *a.MaxResults < 1 || *a.MaxResults > mcpMaxResults {
			return q, mcp.InvalidParams("max_results must be 1..%d", mcpMaxResults)
		}
		q.MaxResults = *a.MaxResults
	}
	if a.ContextLines != nil {
		if *a.ContextLines < 0 || *a.ContextLines > 10 {
			return q, mcp.InvalidParams("context_lines must be 0..10")
		}
		q.Context = *a.ContextLines
	}
	if len(a.Query) > mcpMaxQuery {
		return q, mcp.InvalidParams("query is limited to %d bytes", mcpMaxQuery)
	}
	if a.Query == "" && len(a.Presets) == 0 {
		return q, mcp.InvalidParams("query or presets is required")
	}
	if a.SessionID != "" {
		q.Scope.SessionIDs = []string{a.SessionID}
	}
	if a.DeviceID != "" {
		q.Scope.DeviceIDs = []string{a.DeviceID}
	}
	if a.AdapterID != "" {
		q.Scope.AdapterIDs = []string{a.AdapterID}
	}
	q.Scope.Since, q.Scope.Until = a.Since, a.Until
	return q, nil
}

// mcpHit is a §4.3 hit.
type mcpHit struct {
	SessionID string                `json:"session_id"`
	AdapterID string                `json:"adapter_id,omitempty"`
	DeviceID  string                `json:"device_id,omitempty"`
	TS        time.Time             `json:"ts"`
	Dir       contracts.Direction   `json:"dir"`
	Line      string                `json:"line"`
	Context   *logsearch.HitContext `json:"context,omitempty"`
}

type mcpSearchResult struct {
	Hits       []mcpHit `json:"hits"`
	Truncated  bool     `json:"truncated"`
	Reason     string   `json:"reason,omitempty"`
	NextCursor string   `json:"next_cursor,omitempty"`
}

func mcpClientKey(p contracts.Principal) string {
	if p.ClientID != "" {
		return "mcp:" + p.ClientID
	}
	return "mcp:" + p.Name
}

// toolError turns invalid_argument into InvalidParams (JSON-RPC -32602);
// other errors become isError results.
func toolError(err error) error {
	var ce *contracts.Error
	if errors.As(err, &ce) && ce.Code == contracts.ErrInvalid {
		return mcp.InvalidParams("%s", ce.Message)
	}
	return err
}

func (s *Service) mcpSearch(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a mcpSearchArgs
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	q, err := a.query()
	if err != nil {
		return nil, err
	}
	if err := s.allow(call.Principal, "logs.search", "logs"); err != nil {
		return nil, err
	}
	res, err := s.searcher.Run(ctx, mcpClientKey(call.Principal), q)
	if err != nil {
		return nil, toolError(err)
	}
	out := mcpSearchResult{Hits: make([]mcpHit, 0, len(res.Hits)), Truncated: res.Truncated, Reason: res.Reason,
		NextCursor: res.NextCursor}
	var b strings.Builder
	fmt.Fprintf(&b, "%d hit(s)", len(res.Hits))
	if res.Truncated {
		fmt.Fprintf(&b, " (truncated: %s; continue with cursor)", res.Reason)
	}
	b.WriteByte('\n')
	for _, h := range res.Hits {
		out.Hits = append(out.Hits, mcpHit{SessionID: h.SessionID, AdapterID: h.AdapterID, DeviceID: h.DeviceID,
			TS: h.TS, Dir: h.Dir, Line: h.Line, Context: h.Context})
		fmt.Fprintf(&b, "%s %s: %s\n", h.TS.UTC().Format(time.RFC3339Nano), h.SessionID, h.Line)
	}
	return mcp.TextResult(b.String(), out), nil
}

func (s *Service) mcpReplayMeta(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		SessionID string `json:"session_id"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.SessionID == "" {
		return nil, mcp.InvalidParams("session_id is required")
	}
	if err := s.allow(call.Principal, "replay.read", "session:"+a.SessionID); err != nil {
		return nil, err
	}
	md, err := s.store.Meta(ctx, a.SessionID)
	if err != nil {
		return nil, toolError(err)
	}
	text, _ := json.MarshalIndent(md, "", "  ")
	return mcp.TextResult(string(text), md), nil
}
