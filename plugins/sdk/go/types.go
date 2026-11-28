package csdplugin

// Wire types of the extension-point functions. They mirror the host-side
// types in internal/app/plugin (see ABI.md, "Extension points").

// FingerprintInput is the argument of "fingerprint".
type FingerprintInput struct {
	Text      string `json:"text"`
	SessionID string `json:"session_id,omitempty"`
}

// FingerprintResult is the result of "fingerprint". Empty fields are unknown.
type FingerprintResult struct {
	Matched    bool    `json:"matched"`
	Confidence float64 `json:"confidence,omitempty"` // 0..1
	Vendor     string  `json:"vendor,omitempty"`
	Platform   string  `json:"platform,omitempty"`
	Hostname   string  `json:"hostname,omitempty"`
	Model      string  `json:"model,omitempty"`
	Serial     string  `json:"serial,omitempty"`
	Version    string  `json:"version,omitempty"`
	HARole     string  `json:"ha_role,omitempty"`
}

// PCAPBeginResult is the result of "pcap_begin".
type PCAPBeginResult struct {
	LinkType uint32 `json:"link_type"` // e.g. 1 = Ethernet
}

// PCAPChunkInput is the argument of "pcap_chunk": a line-aligned piece of
// console text.
type PCAPChunkInput struct {
	Text string `json:"text"`
}

// PCAPPacket is one decoded packet.
type PCAPPacket struct {
	TSNS    int64  `json:"ts_ns"`
	Data    []byte `json:"data"`
	OrigLen int    `json:"orig_len,omitempty"`
}

// PCAPChunkResult is the result of "pcap_chunk" and "pcap_end".
type PCAPChunkResult struct {
	Packets []PCAPPacket `json:"packets"`
}

// ParseEventsInput is the argument of "parse_events".
type ParseEventsInput struct {
	SessionID string   `json:"session_id,omitempty"`
	Lines     []string `json:"lines"`
}

// ParsedEvent is one event found in console output.
type ParsedEvent struct {
	Type     string         `json:"type"`
	Severity string         `json:"severity,omitempty"`
	Message  string         `json:"message"`
	Line     int            `json:"line,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
}

// ParseEventsResult is the result of "parse_events".
type ParseEventsResult struct {
	Events []ParsedEvent `json:"events"`
}

// StepDef describes a workflow step type offered by the plugin.
type StepDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Params      map[string]any `json:"params_schema,omitempty"` // JSON Schema
}

// WorkflowStepsResult is the result of "workflow_steps".
type WorkflowStepsResult struct {
	Steps []StepDef `json:"steps"`
}

// WorkflowRunInput is the argument of "workflow_run".
type WorkflowRunInput struct {
	Step      string         `json:"step"`
	SessionID string         `json:"session_id,omitempty"`
	Params    map[string]any `json:"params,omitempty"`
}

// WorkflowRunResult is the result of "workflow_run".
type WorkflowRunResult struct {
	Output map[string]any `json:"output,omitempty"`
}

// RiskRule mirrors contracts.RiskRule (action must be block or approval).
type RiskRule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
	Scope   string `json:"scope,omitempty"`
	Action  string `json:"action"`
}

// RiskRulesResult is the result of "risk_rules".
type RiskRulesResult struct {
	Rules []RiskRule `json:"rules"`
}

// MCPTool describes an MCP tool exposed by the plugin.
type MCPTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema,omitempty"`
}

// MCPToolsResult is the result of "mcp_tools".
type MCPToolsResult struct {
	Tools []MCPTool `json:"tools"`
}

// MCPCallInput is the argument of "mcp_call".
type MCPCallInput struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

// MCPCallResult is the result of "mcp_call".
type MCPCallResult struct {
	Text    string `json:"text"`
	IsError bool   `json:"is_error,omitempty"`
}
