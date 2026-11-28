package plugin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Extension-point adapters wrap a *Loaded plugin behind typed Go interfaces
// that core services consume. Function names and payloads are documented in
// ABI.md ("Extension points").

// Caller is the subset of *Loaded used by adapters (fakeable in tests).
type Caller interface {
	Call(ctx context.Context, fn string, in, out any, opts CallOptions) error
}

// ---- fingerprinter -------------------------------------------------------------

// FingerprintResult is the result of the "fingerprint" function.
type FingerprintResult struct {
	Matched    bool    `json:"matched"`
	Confidence float64 `json:"confidence,omitempty"`
	Vendor     string  `json:"vendor,omitempty"`
	Platform   string  `json:"platform,omitempty"`
	Hostname   string  `json:"hostname,omitempty"`
	Model      string  `json:"model,omitempty"`
	Serial     string  `json:"serial,omitempty"`
	Version    string  `json:"version,omitempty"`
	HARole     string  `json:"ha_role,omitempty"`
}

// Inventory converts the result into fingerprint-sourced inventory fields.
func (r FingerprintResult) Inventory() contracts.DeviceInventory {
	f := func(v string) contracts.InventoryField {
		if v == "" {
			return contracts.InventoryField{}
		}
		return contracts.InventoryField{Value: v, Source: "fingerprint"}
	}
	return contracts.DeviceInventory{Vendor: f(r.Vendor), Platform: f(r.Platform), Hostname: f(r.Hostname),
		Model: f(r.Model), Serial: f(r.Serial), Version: f(r.Version), HARole: f(r.HARole)}
}

// Fingerprinter identifies equipment from console text (§22).
type Fingerprinter struct {
	PluginID string
	c        Caller
}

// NewFingerprinter wraps a plugin implementing the fingerprinter point.
func NewFingerprinter(id string, c Caller) *Fingerprinter { return &Fingerprinter{PluginID: id, c: c} }

// MaxFingerprintText bounds the console text passed to "fingerprint".
const MaxFingerprintText = 256 << 10

// Fingerprint runs the plugin over text (the tail is used if text is long).
func (f *Fingerprinter) Fingerprint(ctx context.Context, sessionID, text string) (FingerprintResult, error) {
	if len(text) > MaxFingerprintText {
		text = text[len(text)-MaxFingerprintText:]
	}
	var r FingerprintResult
	err := f.c.Call(ctx, "fingerprint", map[string]any{"text": text, "session_id": sessionID}, &r, opts(sessionID))
	if err == nil && (r.Confidence < 0 || r.Confidence > 1) {
		return FingerprintResult{}, fmt.Errorf("%w: confidence %v out of range", ErrABI, r.Confidence)
	}
	return r, err
}

func opts(sessionID string) CallOptions {
	if sessionID == "" {
		return CallOptions{}
	}
	return CallOptions{Sessions: []string{sessionID}}
}

// ---- console → pcap ------------------------------------------------------------

// Packet is one packet decoded from console text.
type Packet struct {
	TS      time.Time
	Data    []byte
	OrigLen int
}

// ConsoleToPCAP converts console packet dumps (e.g. FortiGate
// "diagnose sniffer packet") into packets (§56). Input is fed to the plugin
// in line-aligned chunks so memory stays bounded for arbitrarily long logs.
type ConsoleToPCAP struct {
	PluginID string
	c        Caller
	// ChunkSize is the maximum bytes per pcap_chunk call (default 64 KiB).
	ChunkSize int
	// MaxPackets aborts conversion after this many packets (default 1e6).
	MaxPackets int
}

// NewConsoleToPCAP wraps a plugin implementing console_to_pcap. The plugin
// must keep parser state between calls, so pass a plugin with
// max_instances: 1 or a Caller bound to one instance (see Loaded.Session).
func NewConsoleToPCAP(id string, c Caller) *ConsoleToPCAP {
	return &ConsoleToPCAP{PluginID: id, c: c, ChunkSize: 64 << 10, MaxPackets: 1_000_000}
}

type pcapPacketWire struct {
	TSNS    int64  `json:"ts_ns"`
	Data    []byte `json:"data"`
	OrigLen int    `json:"orig_len"`
}

type pcapChunkResult struct {
	Packets []pcapPacketWire `json:"packets"`
}

// Convert streams r through pcap_begin / pcap_chunk* / pcap_end and calls
// emit for every packet. It returns the link type reported by pcap_begin.
func (p *ConsoleToPCAP) Convert(ctx context.Context, r io.Reader, emit func(Packet) error) (uint32, error) {
	var begin struct {
		LinkType uint32 `json:"link_type"`
	}
	if err := p.c.Call(ctx, "pcap_begin", map[string]any{}, &begin, CallOptions{}); err != nil {
		return 0, err
	}
	if begin.LinkType == 0 {
		begin.LinkType = 1
	}
	count := 0
	deliver := func(res pcapChunkResult) error {
		for _, pk := range res.Packets {
			count++
			if count > p.MaxPackets {
				return &contracts.Error{Code: contracts.ErrResourceLimit, Message: "too many packets"}
			}
			ol := pk.OrigLen
			if ol < len(pk.Data) {
				ol = len(pk.Data)
			}
			if err := emit(Packet{TS: time.Unix(0, pk.TSNS).UTC(), Data: pk.Data, OrigLen: ol}); err != nil {
				return err
			}
		}
		return nil
	}
	size := p.ChunkSize
	if size <= 0 || size > MaxCallInput/2 {
		size = 64 << 10
	}
	br := bufio.NewReaderSize(r, 4096)
	var chunk bytes.Buffer
	flush := func() error {
		if chunk.Len() == 0 {
			return nil
		}
		var res pcapChunkResult
		if err := p.c.Call(ctx, "pcap_chunk", map[string]any{"text": chunk.String()}, &res, CallOptions{}); err != nil {
			return err
		}
		chunk.Reset()
		return deliver(res)
	}
	for {
		line, err := br.ReadSlice('\n')
		for errors.Is(err, bufio.ErrBufferFull) { // very long line: split it hard
			if chunk.Len()+len(line) > size {
				if ferr := flush(); ferr != nil {
					return begin.LinkType, ferr
				}
			}
			chunk.Write(line)
			line, err = br.ReadSlice('\n')
		}
		if len(line) > 0 {
			if chunk.Len()+len(line) > size {
				if ferr := flush(); ferr != nil {
					return begin.LinkType, ferr
				}
			}
			chunk.Write(line)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return begin.LinkType, err
		}
		if cerr := ctx.Err(); cerr != nil {
			return begin.LinkType, cerr
		}
	}
	if err := flush(); err != nil {
		return begin.LinkType, err
	}
	var end pcapChunkResult
	if err := p.c.Call(ctx, "pcap_end", map[string]any{}, &end, CallOptions{}); err != nil {
		return begin.LinkType, err
	}
	return begin.LinkType, deliver(end)
}

// ---- event parser ----------------------------------------------------------------

// ParsedEvent is an event recognised in console output.
type ParsedEvent struct {
	Type     string         `json:"type"`
	Severity string         `json:"severity,omitempty"`
	Message  string         `json:"message"`
	Line     int            `json:"line,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
}

// EventParser turns console lines into events.
type EventParser struct {
	PluginID string
	c        Caller
}

// NewEventParser wraps a plugin implementing event_parser.
func NewEventParser(id string, c Caller) *EventParser { return &EventParser{PluginID: id, c: c} }

// MaxParseLines bounds lines per parse_events call.
const MaxParseLines = 1000

// Parse returns events found in lines, as contracts.Event tagged with the
// plugin. At most MaxParseLines lines are sent per call.
func (p *EventParser) Parse(ctx context.Context, sessionID string, lines []string) ([]contracts.Event, error) {
	if len(lines) > MaxParseLines {
		return nil, &contracts.Error{Code: contracts.ErrInvalid, Message: fmt.Sprintf("at most %d lines per call", MaxParseLines)}
	}
	var res struct {
		Events []ParsedEvent `json:"events"`
	}
	if err := p.c.Call(ctx, "parse_events", map[string]any{"lines": lines, "session_id": sessionID}, &res, opts(sessionID)); err != nil {
		return nil, err
	}
	if len(res.Events) > len(lines)+16 {
		return nil, fmt.Errorf("%w: %d events for %d lines", ErrABI, len(res.Events), len(lines))
	}
	out := make([]contracts.Event, 0, len(res.Events))
	for _, e := range res.Events {
		if !reEventType.MatchString(e.Type) {
			return nil, fmt.Errorf("%w: invalid event type %q", ErrABI, e.Type)
		}
		sev := e.Severity
		if !severities[sev] {
			sev = "info"
		}
		data := map[string]any{"plugin_id": p.PluginID}
		for k, v := range e.Data {
			data[k] = v
		}
		if e.Line > 0 {
			data["line"] = e.Line
		}
		out = append(out, contracts.Event{ID: newID(), TS: contracts.Now(), Severity: sev, Category: "plugin",
			Type: "plugin." + p.PluginID + "." + e.Type, Message: truncate(e.Message, 1024), SessionID: sessionID,
			Source: contracts.SourcePlugin, Data: data})
	}
	return out, nil
}

// ---- workflow step -------------------------------------------------------------

// StepDef describes a workflow step type offered by a plugin.
type StepDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Params      map[string]any `json:"params_schema,omitempty"`
}

// WorkflowStep exposes plugin-defined workflow (and macro) steps.
type WorkflowStep struct {
	PluginID string
	c        Caller
}

// NewWorkflowStep wraps a plugin implementing workflow_step.
func NewWorkflowStep(id string, c Caller) *WorkflowStep { return &WorkflowStep{PluginID: id, c: c} }

var reName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Steps lists step types. Names are returned qualified "plugin:<id>:<name>".
func (w *WorkflowStep) Steps(ctx context.Context) ([]StepDef, error) {
	var res struct {
		Steps []StepDef `json:"steps"`
	}
	if err := w.c.Call(ctx, "workflow_steps", map[string]any{}, &res, CallOptions{}); err != nil {
		return nil, err
	}
	if len(res.Steps) > 64 {
		return nil, fmt.Errorf("%w: too many steps", ErrABI)
	}
	for i, s := range res.Steps {
		if !reName.MatchString(s.Name) {
			return nil, fmt.Errorf("%w: invalid step name %q", ErrABI, s.Name)
		}
		res.Steps[i].Name = "plugin:" + w.PluginID + ":" + s.Name
	}
	return res.Steps, nil
}

// Run executes step (qualified or bare name) bound to sessionID.
func (w *WorkflowStep) Run(ctx context.Context, step, sessionID string, params map[string]any) (map[string]any, error) {
	step = strings.TrimPrefix(step, "plugin:"+w.PluginID+":")
	if !reName.MatchString(step) {
		return nil, &contracts.Error{Code: contracts.ErrInvalid, Message: "invalid step name"}
	}
	var res struct {
		Output map[string]any `json:"output"`
	}
	err := w.c.Call(ctx, "workflow_run", map[string]any{"step": step, "session_id": sessionID, "params": params}, &res, opts(sessionID))
	return res.Output, err
}

// ---- risk rules ----------------------------------------------------------------

// RiskRulesProvider supplies additional risk rules (§43). Plugins may only
// tighten policy: rules with action "allow" are rejected.
type RiskRulesProvider struct {
	PluginID string
	c        Caller
}

// NewRiskRulesProvider wraps a plugin implementing risk_rules.
func NewRiskRulesProvider(id string, c Caller) *RiskRulesProvider {
	return &RiskRulesProvider{PluginID: id, c: c}
}

// Rules returns validated rules with IDs prefixed "plugin:<id>:".
func (p *RiskRulesProvider) Rules(ctx context.Context) ([]contracts.RiskRule, error) {
	var res struct {
		Rules []contracts.RiskRule `json:"rules"`
	}
	if err := p.c.Call(ctx, "risk_rules", map[string]any{}, &res, CallOptions{}); err != nil {
		return nil, err
	}
	if len(res.Rules) > 256 {
		return nil, fmt.Errorf("%w: too many rules", ErrABI)
	}
	out := make([]contracts.RiskRule, 0, len(res.Rules))
	for _, r := range res.Rules {
		if r.ID == "" || len(r.ID) > 64 {
			return nil, fmt.Errorf("%w: rule needs an id", ErrABI)
		}
		if r.Action != contracts.RiskBlock && r.Action != contracts.RiskApproval && r.Action != contracts.RiskConfirm {
			return nil, fmt.Errorf("%w: rule %s: plugins may only use block, confirm or approval actions", ErrABI, r.ID)
		}
		if len(r.Pattern) == 0 || len(r.Pattern) > 1024 {
			return nil, fmt.Errorf("%w: rule %s: pattern length", ErrABI, r.ID)
		}
		if _, err := regexp.Compile(r.Pattern); err != nil {
			return nil, fmt.Errorf("%w: rule %s: %v", ErrABI, r.ID, err)
		}
		if r.Scope == "" {
			r.Scope = "global"
		}
		if r.Scope != "global" && !strings.HasPrefix(r.Scope, "vendor:") && !strings.HasPrefix(r.Scope, "device:") && !strings.HasPrefix(r.Scope, "profile:") {
			return nil, fmt.Errorf("%w: rule %s: invalid scope", ErrABI, r.ID)
		}
		r.ID = "plugin:" + p.PluginID + ":" + r.ID
		r.MaintenanceWindow = ""
		r.Enabled = true
		out = append(out, r)
	}
	return out, nil
}

// ---- MCP tools -----------------------------------------------------------------

// MCPTool is a tool exposed to MCP clients.
type MCPTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema,omitempty"`
}

// MCPToolResult is a tool call result.
type MCPToolResult struct {
	Text    string `json:"text"`
	IsError bool   `json:"is_error,omitempty"`
}

// MCPToolsProvider exposes plugin tools via MCP (requires mcp.expose).
type MCPToolsProvider struct {
	PluginID string
	c        Caller
}

// NewMCPToolsProvider wraps a plugin implementing mcp_tools.
func NewMCPToolsProvider(id string, c Caller) *MCPToolsProvider {
	return &MCPToolsProvider{PluginID: id, c: c}
}

// ToolPrefix returns the MCP tool-name prefix for the plugin
// ("plugin_<id with non-alnum as _>__").
func (p *MCPToolsProvider) ToolPrefix() string {
	var b strings.Builder
	b.WriteString("plugin_")
	for _, r := range p.PluginID {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	b.WriteString("__")
	return b.String()
}

// Tools lists tools with namespaced names.
func (p *MCPToolsProvider) Tools(ctx context.Context) ([]MCPTool, error) {
	var res struct {
		Tools []MCPTool `json:"tools"`
	}
	if err := p.c.Call(ctx, "mcp_tools", map[string]any{}, &res, CallOptions{}); err != nil {
		return nil, err
	}
	if len(res.Tools) > 64 {
		return nil, fmt.Errorf("%w: too many tools", ErrABI)
	}
	for i, t := range res.Tools {
		if !reName.MatchString(t.Name) {
			return nil, fmt.Errorf("%w: invalid tool name %q", ErrABI, t.Name)
		}
		res.Tools[i].Name = p.ToolPrefix() + t.Name
		res.Tools[i].Description = truncate(t.Description, 2048)
	}
	return res.Tools, nil
}

// CallTool invokes a tool by its namespaced name (as returned by Tools).
func (p *MCPToolsProvider) CallTool(ctx context.Context, name string, args json.RawMessage, sessionID string) (MCPToolResult, error) {
	bare, ok := strings.CutPrefix(name, p.ToolPrefix())
	name = bare
	if !ok || !reName.MatchString(name) {
		return MCPToolResult{}, &contracts.Error{Code: contracts.ErrInvalid, Message: "invalid tool name"}
	}
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	var res MCPToolResult
	err := p.c.Call(ctx, "mcp_call", map[string]any{"name": name, "arguments": args, "session_id": sessionID}, &res, opts(sessionID))
	return res, err
}
