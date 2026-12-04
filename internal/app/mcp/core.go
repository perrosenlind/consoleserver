package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// CoreDeps are the services used by the M1 core tools.
type CoreDeps struct {
	Broker    contracts.Broker
	Adapters  api.AdapterRepo
	Devices   api.DeviceRepo
	Bookmarks api.BookmarkRepo
	Agent     api.Agent // optional
}

// Limits for core tools.
const (
	maxListItems     = 1000
	maxWait          = 60 * time.Second
	maxExpectTimeout = 120 * time.Second
	maxReadBytes     = 1 << 20
	defReadBytes     = 16 << 10
	defExpectBytes   = 64 << 10
	maxRegexLen      = 1024
	maxInputBytes    = 64 << 10
)

// Core returns the M1 tool provider (docs/02-interfaces.md §6).
func Core(d CoreDeps) ToolProvider { return &core{d} }

type core struct{ d CoreDeps }

func schema(s string) json.RawMessage {
	if !json.Valid([]byte(s)) {
		panic("mcp: invalid schema JSON: " + s)
	}
	return json.RawMessage(s)
}

const sessionIDProp = `"session_id":{"type":"string","minLength":1,"description":"Session id from list_sessions/open_session"}`

func (c *core) Tools() []Tool {
	ro := &ToolAnnotations{ReadOnlyHint: boolp(true), OpenWorldHint: boolp(false)}
	return []Tool{
		{
			Name: "list_adapters", Title: "List serial adapters",
			Description: "List serial adapters with their persistent names, identity, presence state, current settings and linked device.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{"configured":{"type":"boolean","description":"true = configured only, false = newly discovered only; omit for all"}}}`),
			Annotations: ro, Handler: c.listAdapters,
		},
		{
			Name: "list_devices", Title: "List devices",
			Description: "List devices (equipment connected to adapters or reachable via SSH/Telnet), optionally filtered by group id.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{"group":{"type":"string","description":"Device group id"}}}`),
			Annotations: ro, Handler: c.listDevices,
		},
		{
			Name: "list_sessions", Title: "List sessions",
			Description: "List open terminal sessions with TX mode, config lock, attached clients and head_seq (newest output sequence number).",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{}}`),
			Annotations: ro, Handler: c.listSessions,
		},
		{
			Name: "open_session", Title: "Open session",
			Description: "Open (or join) a terminal session. For kind=serial, target is an adapter id and the existing session for that adapter is returned if one is open.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["kind","target"],"properties":{` +
				`"kind":{"type":"string","enum":["serial","ssh","telnet","shell"]},` +
				`"target":{"type":"string","minLength":1,"maxLength":256,"description":"adapter id (serial), ssh/telnet profile id, or \"local\" (shell)"},` +
				`"title":{"type":"string","maxLength":128}}}`),
			Annotations: &ToolAnnotations{ReadOnlyHint: boolp(false), DestructiveHint: boolp(false), IdempotentHint: boolp(true), OpenWorldHint: boolp(true)},
			Handler:     c.openSession,
		},
		{
			Name: "read_output", Title: "Read session output",
			Description: "Read terminal output after from_seq (exclusive; omit or 0 for live tail), waiting up to wait_ms for the first data. " +
				"Returns text and next_seq; pass next_seq as from_seq on the next call to continue without loss. Lost frames are reported as [gap N].",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{` + sessionIDProp + `,` +
				`"from_seq":{"type":"integer","minimum":0},` +
				`"wait_ms":{"type":"integer","minimum":0,"maximum":60000,"default":0},` +
				`"max_bytes":{"type":"integer","minimum":1,"maximum":1048576,"default":16384},` +
				`"strip_ansi":{"type":"boolean","default":true,"description":"Remove terminal escape sequences and normalise line endings"}}}`),
			OutputSchema: schema(`{"type":"object","required":["text","next_seq"],"properties":{"text":{"type":"string"},"next_seq":{"type":"integer"},"frames":{"type":"integer"},"bytes":{"type":"integer"},"gaps":{"type":"integer"}}}`),
			Annotations:  ro, Handler: c.readOutput,
		},
		{
			Name: "send_input", Title: "Send input",
			Description: "Send text to a session (tagged source MCP; subject to TX mode, risk and redaction policy). append_newline adds a carriage return.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["session_id","text"],"properties":{` + sessionIDProp + `,` +
				`"text":{"type":"string","maxLength":65536},"append_newline":{"type":"boolean","default":false}}}`),
			Annotations: &ToolAnnotations{ReadOnlyHint: boolp(false), DestructiveHint: boolp(true), OpenWorldHint: boolp(true)},
			Handler:     c.sendInput,
		},
		{
			Name: "send_and_expect", Title: "Send and wait for pattern",
			Description: "Send text (with a carriage return unless append_newline=false), then wait up to timeout_ms for the output to match expect_regex (RE2 syntax). " +
				"Returns matched, the match, capture groups, the output seen and next_seq.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["session_id","text","expect_regex"],"properties":{` + sessionIDProp + `,` +
				`"text":{"type":"string","maxLength":65536},` +
				`"expect_regex":{"type":"string","minLength":1,"maxLength":1024},` +
				`"timeout_ms":{"type":"integer","minimum":1,"maximum":120000,"default":10000},` +
				`"append_newline":{"type":"boolean","default":true},` +
				`"strip_ansi":{"type":"boolean","default":true},` +
				`"max_bytes":{"type":"integer","minimum":1,"maximum":1048576,"default":65536,"description":"Output buffer bound (oldest bytes dropped)"}}}`),
			OutputSchema: schema(`{"type":"object","required":["matched","output","next_seq"],"properties":{"matched":{"type":"boolean"},"match":{"type":"string"},"groups":{"type":"array","items":{"type":"string"}},"output":{"type":"string"},"next_seq":{"type":"integer"},"elapsed_ms":{"type":"integer"},"truncated":{"type":"boolean"}}}`),
			Annotations:  &ToolAnnotations{ReadOnlyHint: boolp(false), DestructiveHint: boolp(true), OpenWorldHint: boolp(true)},
			Handler:      c.sendAndExpect,
		},
		{
			Name: "close_session", Title: "Close session",
			Description: "Close a session. For serial sessions this closes the logical session; the adapter remains managed by the host agent.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{` + sessionIDProp + `}}`),
			Annotations: &ToolAnnotations{ReadOnlyHint: boolp(false), DestructiveHint: boolp(true), IdempotentHint: boolp(true), OpenWorldHint: boolp(false)},
			Handler:     c.closeSession,
		},
		{
			Name: "send_break", Title: "Send BREAK",
			Description: "Send a serial BREAK signal (e.g. to enter a boot loader).",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{` + sessionIDProp + `,` +
				`"duration_ms":{"type":"integer","minimum":1,"maximum":10000,"default":250}}}`),
			Annotations: &ToolAnnotations{ReadOnlyHint: boolp(false), DestructiveHint: boolp(true), OpenWorldHint: boolp(true)},
			Handler:     c.sendBreak,
		},
		{
			Name: "set_tx_mode", Title: "Set TX mode",
			Description: "Set the session TX mode: shared (all may write), exclusive (only owner; defaults to this MCP client), readonly.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["session_id","mode"],"properties":{` + sessionIDProp + `,` +
				`"mode":{"type":"string","enum":["shared","exclusive","readonly"]},"owner":{"type":"string","description":"Client id for exclusive mode"}}}`),
			Annotations: &ToolAnnotations{ReadOnlyHint: boolp(false), DestructiveHint: boolp(false), IdempotentHint: boolp(true), OpenWorldHint: boolp(false)},
			Handler:     c.setTXMode,
		},
		{
			Name: "add_bookmark", Title: "Add bookmark",
			Description: "Add a timestamped bookmark (annotation) to the session log, usable as an export boundary.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{` + sessionIDProp + `,` +
				`"comment":{"type":"string","maxLength":1024}}}`),
			Annotations: &ToolAnnotations{ReadOnlyHint: boolp(false), DestructiveHint: boolp(false), OpenWorldHint: boolp(false)},
			Handler:     c.addBookmark,
		},
		{
			Name: "get_usb_topology", Title: "USB topology",
			Description: "Return the physical USB topology tree (hubs, ports, devices) with serial adapters marked by adapter_key.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{}}`),
			Annotations: ro, Handler: c.usbTopology,
		},
	}
}

func jsonResult(v any) *Result {
	b, _ := json.MarshalIndent(v, "", "  ")
	return TextResult(string(b), v)
}

func (c *core) listAdapters(ctx context.Context, call Call) (*Result, error) {
	var a struct {
		Configured *bool `json:"configured"`
	}
	if err := DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	items, err := c.d.Adapters.ListAdapters(ctx, api.AdapterFilter{Configured: a.Configured}, api.ListQuery{Limit: maxListItems})
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []contracts.Adapter{}
	}
	return jsonResult(map[string]any{"adapters": items}), nil
}

func (c *core) listDevices(ctx context.Context, call Call) (*Result, error) {
	var a struct {
		Group string `json:"group"`
	}
	if err := DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	items, err := c.d.Devices.ListDevices(ctx, a.Group, api.ListQuery{Limit: maxListItems})
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []contracts.Device{}
	}
	return jsonResult(map[string]any{"devices": items}), nil
}

func (c *core) listSessions(ctx context.Context, call Call) (*Result, error) {
	if err := DecodeArgs(call.Args, &struct{}{}); err != nil {
		return nil, err
	}
	ss, err := c.d.Broker.ListSessions(ctx)
	if err != nil {
		return nil, err
	}
	if ss == nil {
		ss = []contracts.Session{}
	}
	return jsonResult(map[string]any{"sessions": ss}), nil
}

func (c *core) openSession(ctx context.Context, call Call) (*Result, error) {
	var a struct {
		Kind   contracts.SessionKind `json:"kind"`
		Target string                `json:"target"`
		Title  string                `json:"title"`
	}
	if err := DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	switch a.Kind {
	case contracts.KindSerial, contracts.KindSSH, contracts.KindTelnet, contracts.KindShell:
	default:
		return nil, InvalidParams("kind must be serial|ssh|telnet|shell")
	}
	if a.Target == "" || len(a.Target) > 256 || utf8.RuneCountInString(a.Title) > 128 {
		return nil, InvalidParams("target is required (max 256 chars); title max 128 chars")
	}
	if a.Kind == contracts.KindShell && !shellAllowed(call.Principal) {
		return nil, &contracts.Error{Code: contracts.ErrForbidden, Message: "opening a local shell requires role admin",
			Details: map[string]any{"required_role": string(contracts.RoleAdmin)}}
	}
	// Target validity (adapter exists/present) is decided by the broker.
	s, err := c.d.Broker.OpenSession(ctx, contracts.OpenSessionRequest{Kind: a.Kind, Target: a.Target, Title: a.Title, Principal: call.Principal})
	if err != nil {
		return nil, err
	}
	return jsonResult(s), nil
}

// renderFrames converts frames to text. TX echo is omitted (devices echo
// input themselves); events are rendered inline.
func renderFrames(frames []contracts.Frame, strip bool) string {
	var b strings.Builder
	for _, f := range frames {
		switch f.Dir {
		case contracts.DirRX:
			b.Write(f.Data)
		case contracts.DirEvent:
			if f.Event == nil {
				continue
			}
			if f.Event.Type == contracts.EvGap {
				fmt.Fprintf(&b, "\n[gap %d]\n", f.Event.Count)
			} else {
				fmt.Fprintf(&b, "\n[%s]\n", f.Event.Type)
			}
		}
	}
	if strip {
		return StripANSI(b.String())
	}
	return strings.ToValidUTF8(b.String(), "�")
}

func (c *core) readOutput(ctx context.Context, call Call) (*Result, error) {
	var a struct {
		SessionID string `json:"session_id"`
		FromSeq   uint64 `json:"from_seq"`
		WaitMS    int    `json:"wait_ms"`
		MaxBytes  int    `json:"max_bytes"`
		StripANSI *bool  `json:"strip_ansi"`
	}
	if err := DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.SessionID == "" {
		return nil, InvalidParams("session_id is required")
	}
	wait := time.Duration(a.WaitMS) * time.Millisecond
	if a.WaitMS < 0 || wait > maxWait {
		return nil, InvalidParams("wait_ms must be 0..60000")
	}
	if a.MaxBytes == 0 {
		a.MaxBytes = defReadBytes
	}
	if a.MaxBytes < 1 || a.MaxBytes > maxReadBytes {
		return nil, InvalidParams("max_bytes must be 1..1048576")
	}
	out, err := api.CollectOutput(ctx, c.d.Broker, a.SessionID, call.Principal, a.FromSeq, wait, a.MaxBytes)
	if err != nil {
		return nil, err
	}
	text := renderFrames(out.Frames, a.StripANSI == nil || *a.StripANSI)
	return TextResult(text, map[string]any{
		"text": text, "next_seq": out.NextSeq, "frames": len(out.Frames), "bytes": out.Bytes, "gaps": out.Gaps,
	}), nil
}

func inputBytes(text string, newline bool) ([]byte, error) {
	data := []byte(text)
	if newline {
		data = append(data, '\r')
	}
	if len(data) == 0 {
		return nil, InvalidParams("text is empty")
	}
	if len(data) > maxInputBytes {
		return nil, InvalidParams("text too large (max %d bytes)", maxInputBytes)
	}
	return data, nil
}

func (c *core) sendInput(ctx context.Context, call Call) (*Result, error) {
	var a struct {
		SessionID     string `json:"session_id"`
		Text          string `json:"text"`
		AppendNewline bool   `json:"append_newline"`
	}
	if err := DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.SessionID == "" {
		return nil, InvalidParams("session_id is required")
	}
	data, err := inputBytes(a.Text, a.AppendNewline)
	if err != nil {
		return nil, err
	}
	if err := c.d.Broker.Send(ctx, a.SessionID, contracts.TXRequest{Data: data, Principal: call.Principal}); err != nil {
		return nil, err
	}
	return TextResult(fmt.Sprintf("sent %d bytes", len(data)), map[string]any{"bytes": len(data)}), nil
}

func (c *core) sendAndExpect(ctx context.Context, call Call) (*Result, error) {
	var a struct {
		SessionID     string `json:"session_id"`
		Text          string `json:"text"`
		ExpectRegex   string `json:"expect_regex"`
		TimeoutMS     int    `json:"timeout_ms"`
		AppendNewline *bool  `json:"append_newline"`
		StripANSI     *bool  `json:"strip_ansi"`
		MaxBytes      int    `json:"max_bytes"`
	}
	if err := DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.SessionID == "" {
		return nil, InvalidParams("session_id is required")
	}
	if a.ExpectRegex == "" || len(a.ExpectRegex) > maxRegexLen {
		return nil, InvalidParams("expect_regex must be 1..%d chars", maxRegexLen)
	}
	re, err := regexp.Compile(a.ExpectRegex)
	if err != nil {
		return nil, InvalidParams("expect_regex: %v", err)
	}
	if a.TimeoutMS == 0 {
		a.TimeoutMS = 10000
	}
	timeout := time.Duration(a.TimeoutMS) * time.Millisecond
	if a.TimeoutMS < 1 || timeout > maxExpectTimeout {
		return nil, InvalidParams("timeout_ms must be 1..120000")
	}
	if a.MaxBytes == 0 {
		a.MaxBytes = defExpectBytes
	}
	if a.MaxBytes < 1 || a.MaxBytes > maxReadBytes {
		return nil, InvalidParams("max_bytes must be 1..1048576")
	}
	data, err := inputBytes(a.Text, a.AppendNewline == nil || *a.AppendNewline)
	if err != nil {
		return nil, err
	}
	strip := a.StripANSI == nil || *a.StripANSI

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// Attach from the current head before sending so the reply cannot be
	// missed even if the broker registers the subscriber after the stream
	// handshake (the ring replays anything after head).
	sess, err := c.d.Broker.GetSession(ctx, a.SessionID)
	if err != nil {
		return nil, err
	}
	sub, err := c.d.Broker.Attach(ctx, a.SessionID, call.Principal, sess.HeadSeq, false)
	if err != nil {
		return nil, err
	}
	defer sub.Close()
	start := time.Now()
	if err := c.d.Broker.Send(ctx, a.SessionID, contracts.TXRequest{Data: data, Principal: call.Principal}); err != nil {
		return nil, err
	}
	buf := newTailBuffer(a.MaxBytes)
	var nextSeq uint64
	result := func(m []string) *Result {
		text := buf.String()
		if strip {
			text = StripANSI(text)
		} else {
			text = strings.ToValidUTF8(text, "�")
		}
		st := map[string]any{
			"matched": m != nil, "output": text, "next_seq": nextSeq,
			"elapsed_ms": time.Since(start).Milliseconds(), "truncated": buf.truncated,
		}
		if m != nil {
			st["match"] = m[0]
			st["groups"] = m[1:]
			return TextResult(text, st)
		}
		r := TextResult(fmt.Sprintf("timeout after %s waiting for /%s/; output so far:\n%s", timeout, a.ExpectRegex, text), st)
		r.IsError = true
		return r
	}
	for {
		select {
		case f, ok := <-sub.Frames():
			if !ok {
				return ErrorResult(contracts.Errf(contracts.ErrUnavailable, "session stream ended before the pattern matched"),
					map[string]any{"matched": false, "output": buf.String(), "next_seq": nextSeq}), nil
			}
			if f.Seq > nextSeq {
				nextSeq = f.Seq
			}
			if f.Dir != contracts.DirRX {
				continue
			}
			buf.Write(f.Data)
			hay := buf.String()
			if strip {
				hay = StripANSI(hay)
			}
			if m := re.FindStringSubmatch(hay); m != nil {
				return result(m), nil
			}
		case <-ctx.Done():
			return result(nil), nil
		}
	}
}

func (c *core) closeSession(ctx context.Context, call Call) (*Result, error) {
	var a struct {
		SessionID string `json:"session_id"`
	}
	if err := DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.SessionID == "" {
		return nil, InvalidParams("session_id is required")
	}
	if err := c.d.Broker.CloseSession(ctx, a.SessionID, call.Principal); err != nil {
		return nil, err
	}
	return TextResult("closed", map[string]any{"session_id": a.SessionID}), nil
}

func (c *core) sendBreak(ctx context.Context, call Call) (*Result, error) {
	var a struct {
		SessionID  string `json:"session_id"`
		DurationMS int    `json:"duration_ms"`
	}
	if err := DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.SessionID == "" {
		return nil, InvalidParams("session_id is required")
	}
	if a.DurationMS == 0 {
		a.DurationMS = 250
	}
	if a.DurationMS < 1 || a.DurationMS > 10000 {
		return nil, InvalidParams("duration_ms must be 1..10000")
	}
	d := time.Duration(a.DurationMS) * time.Millisecond
	if err := c.d.Broker.SendBreak(ctx, a.SessionID, d, call.Principal); err != nil {
		return nil, err
	}
	return TextResult("break sent ("+d.String()+")", map[string]any{"duration_ms": a.DurationMS}), nil
}

func (c *core) setTXMode(ctx context.Context, call Call) (*Result, error) {
	var a struct {
		SessionID string           `json:"session_id"`
		Mode      contracts.TXMode `json:"mode"`
		Owner     string           `json:"owner"`
	}
	if err := DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.SessionID == "" {
		return nil, InvalidParams("session_id is required")
	}
	owner, verr := api.ValidateTXMode(a.Mode, a.Owner, call.Principal)
	if verr != nil {
		return nil, InvalidParams("%s", verr.Message)
	}
	if err := c.d.Broker.SetTXMode(ctx, a.SessionID, a.Mode, owner, call.Principal); err != nil {
		return nil, err
	}
	s, err := c.d.Broker.GetSession(ctx, a.SessionID)
	if err != nil {
		return nil, err
	}
	return jsonResult(s), nil
}

func (c *core) addBookmark(ctx context.Context, call Call) (*Result, error) {
	var a struct {
		SessionID string `json:"session_id"`
		Comment   string `json:"comment"`
	}
	if err := DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.SessionID == "" {
		return nil, InvalidParams("session_id is required")
	}
	if utf8.RuneCountInString(a.Comment) > 1024 {
		return nil, InvalidParams("comment too long (max 1024)")
	}
	bm, err := api.AddBookmark(ctx, c.d.Broker, c.d.Bookmarks, a.SessionID, a.Comment, call.Principal)
	if err != nil {
		return nil, err
	}
	return jsonResult(bm), nil
}

func (c *core) usbTopology(ctx context.Context, call Call) (*Result, error) {
	if err := DecodeArgs(call.Args, &struct{}{}); err != nil {
		return nil, err
	}
	if c.d.Agent == nil {
		return nil, contracts.Errf(contracts.ErrUnavailable, "host agent not configured")
	}
	n, err := c.d.Agent.USBTopology(ctx)
	if err != nil {
		return nil, err
	}
	return jsonResult(n), nil
}
