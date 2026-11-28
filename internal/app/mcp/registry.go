// Package mcp implements the csd MCP server (Streamable HTTP transport,
// JSON-RPC 2.0) at /mcp (docs/02-interfaces.md §6). Tools come from
// ToolProviders so later milestones (macros, workflows, network tools,
// files, captures) can register their own from other packages.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Tool is one MCP tool.
type Tool struct {
	Name         string           `json:"name"`
	Title        string           `json:"title,omitempty"`
	Description  string           `json:"description"`
	InputSchema  json.RawMessage  `json:"inputSchema"`
	OutputSchema json.RawMessage  `json:"outputSchema,omitempty"`
	Annotations  *ToolAnnotations `json:"annotations,omitempty"`
	// Handler runs the tool. Return InvalidParams(...) for argument errors
	// (JSON-RPC error -32602); any other error becomes an isError result.
	Handler func(ctx context.Context, call Call) (*Result, error) `json:"-"`
}

// ToolAnnotations are MCP behaviour hints.
type ToolAnnotations struct {
	ReadOnlyHint    *bool `json:"readOnlyHint,omitempty"`
	DestructiveHint *bool `json:"destructiveHint,omitempty"`
	IdempotentHint  *bool `json:"idempotentHint,omitempty"`
	OpenWorldHint   *bool `json:"openWorldHint,omitempty"`
}

// Call is a tool invocation.
type Call struct {
	Principal contracts.Principal // Source is always MCP
	Args      json.RawMessage
}

// Content is a tool result content block (text only for now).
type Content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// Result is a tools/call result.
type Result struct {
	Content           []Content `json:"content"`
	StructuredContent any       `json:"structuredContent,omitempty"`
	IsError           bool      `json:"isError,omitempty"`
}

// ToolProvider contributes tools to the server.
type ToolProvider interface {
	Tools() []Tool
}

// ToolsFunc adapts a function to ToolProvider.
type ToolsFunc func() []Tool

// Tools implements ToolProvider.
func (f ToolsFunc) Tools() []Tool { return f() }

// Resource describes a readable resource.
type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// ResourceTemplate describes a parameterised resource URI.
type ResourceTemplate struct {
	URITemplate string `json:"uriTemplate"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// ResourceContents is one resources/read content item.
type ResourceContents struct {
	URI      string `json:"uri"`
	MimeType string `json:"mimeType,omitempty"`
	Text     string `json:"text"`
}

// ResourceProvider contributes resources. Read returns (nil, nil) when the
// URI is not handled by this provider.
type ResourceProvider interface {
	Resources(ctx context.Context) ([]Resource, error)
	Templates() []ResourceTemplate
	Read(ctx context.Context, uri string) ([]ResourceContents, error)
}

// paramsError marks invalid tool arguments.
type paramsError struct{ msg string }

func (e *paramsError) Error() string { return e.msg }

// InvalidParams returns an error reported as JSON-RPC -32602.
func InvalidParams(format string, a ...any) error { return &paramsError{fmt.Sprintf(format, a...)} }

// IsInvalidParams reports whether err came from InvalidParams.
func IsInvalidParams(err error) bool {
	var pe *paramsError
	return errors.As(err, &pe)
}

// DecodeArgs strictly decodes tool arguments into dst (unknown fields
// rejected; empty/null args allowed).
func DecodeArgs(raw json.RawMessage, dst any) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || string(raw) == "null" {
		raw = []byte("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return InvalidParams("invalid arguments: %v", err)
	}
	return nil
}

// TextResult returns a successful result with text and structured content.
func TextResult(text string, structured any) *Result {
	return &Result{Content: []Content{{Type: "text", Text: text}}, StructuredContent: structured}
}

// ErrorResult returns an isError result describing err.
func ErrorResult(err error, structured any) *Result {
	msg := err.Error()
	var ce *contracts.Error
	if errors.As(err, &ce) {
		b, _ := json.Marshal(map[string]any{"error": ce})
		msg = string(b)
	}
	return &Result{Content: []Content{{Type: "text", Text: msg}}, StructuredContent: structured, IsError: true}
}

var toolNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)

// validateTool checks a tool definition at registration time.
func validateTool(t Tool) error {
	if !toolNameRe.MatchString(t.Name) {
		return fmt.Errorf("mcp: invalid tool name %q", t.Name)
	}
	if t.Handler == nil {
		return fmt.Errorf("mcp: tool %q has no handler", t.Name)
	}
	var schema map[string]any
	if err := json.Unmarshal(t.InputSchema, &schema); err != nil || schema["type"] != "object" {
		return fmt.Errorf("mcp: tool %q input schema must be a JSON object schema", t.Name)
	}
	if len(t.OutputSchema) > 0 {
		if err := json.Unmarshal(t.OutputSchema, &schema); err != nil || schema["type"] != "object" {
			return fmt.Errorf("mcp: tool %q output schema must be a JSON object schema", t.Name)
		}
	}
	return nil
}

func boolp(b bool) *bool { return &b }
