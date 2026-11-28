// Command kitchensink is a test guest exercising every host function, every
// extension point and the runtime limits. Built by TestMain.
package main

import (
	"encoding/hex"
	"errors"
	"os"
	"strings"

	csd "github.com/perrosenlind/consoleserver/plugins/sdk/go"
)

type opIn struct {
	Op        string            `json:"op"`
	Session   string            `json:"session"`
	Text      string            `json:"text"`
	Name      string            `json:"name"`
	Path      string            `json:"path"`
	Data      string            `json:"data"`
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers"`
	Key       string            `json:"key"`
	N         int               `json:"n"`
	UseHandle bool              `json:"use_handle"`
}

type opOut struct {
	OK      bool   `json:"ok"`
	Code    int    `json:"code,omitempty"`
	Name    string `json:"name,omitempty"`
	Message string `json:"message,omitempty"`
	Value   any    `json:"value,omitempty"`
}

func result(v any, err error) (opOut, error) {
	if err != nil {
		var e *csd.Error
		if errors.As(err, &e) {
			return opOut{Code: e.Code, Name: e.Name, Message: e.Message}, nil
		}
		return opOut{Name: "go", Message: err.Error()}, nil
	}
	return opOut{OK: true, Value: v}, nil
}

func op(in opIn) (opOut, error) {
	switch in.Op {
	case "log":
		return result(nil, csd.Log("info", in.Text, map[string]any{"k": "v"}))
	case "serial_read":
		b, err := csd.SerialReadBuffer(in.Session, 0, in.N)
		return result(map[string]any{"text": string(b.Data), "next": b.NextSeq}, err)
	case "serial_send":
		text := in.Text
		if in.UseHandle {
			h, err := csd.SecretUse(in.Name)
			if err != nil {
				return result(nil, err)
			}
			text = strings.ReplaceAll(text, "SECRET", "{{secret:"+h+"}}")
		}
		return result(nil, csd.SerialSend(in.Session, text))
	case "secret_use":
		h, err := csd.SecretUse(in.Name)
		return result(h, err)
	case "secret_read":
		v, err := csd.SecretRead(in.Name)
		return result(string(v), err)
	case "http":
		hdr := in.Headers
		if in.UseHandle {
			h, err := csd.SecretUse(in.Name)
			if err != nil {
				return result(nil, err)
			}
			hdr = map[string]string{"Authorization": "Bearer {{secret:" + h + "}}"}
		}
		r, err := csd.HTTPFetch(csd.HTTPRequest{Method: "GET", URL: in.URL, Headers: hdr})
		return result(map[string]any{"status": r.Status, "body": string(r.Body)}, err)
	case "fs_read":
		b, err := csd.FSRead(in.Path)
		return result(string(b), err)
	case "fs_write":
		return result(nil, csd.FSWrite(in.Path, []byte(in.Data)))
	case "data_read":
		b, err := csd.DataRead(in.Name)
		return result(string(b), err)
	case "emit":
		return result(nil, csd.EmitEvent(csd.Event{Type: in.Name, Message: in.Text, SessionID: in.Session}))
	case "kv_set":
		v := []byte(in.Data)
		if in.N < 0 {
			v = nil
		}
		return result(nil, csd.KVSet(in.Key, v))
	case "kv_get":
		v, found, err := csd.KVGet(in.Key)
		return result(map[string]any{"value": string(v), "found": found}, err)
	case "budget":
		for i := 0; i < in.N; i++ {
			if err := csd.Log("debug", "tick", nil); err != nil {
				return result(i, err)
			}
		}
		return result(in.N, nil)
	case "wasi_read":
		b, err := os.ReadFile(in.Path)
		return result(string(b), err)
	case "wasi_write":
		return result(nil, os.WriteFile(in.Path, []byte(in.Data), 0o644))
	case "env":
		return result(map[string]any{"env": len(os.Environ()), "args": len(os.Args)}, nil)
	case "stdout":
		os.Stdout.WriteString(strings.Repeat("x", in.N))
		os.Stderr.WriteString("to stderr\n")
		return result(nil, nil)
	}
	return opOut{}, errors.New("unknown op " + in.Op)
}

var hold [][]byte

// pcap state (kept across calls on a pinned instance)
var pcapLines int

func init() {
	csd.HandleJSON("op", op)
	csd.Handle("echo", func(in []byte) (any, error) { return string(in), nil })
	csd.Handle("spin", func([]byte) (any, error) {
		for {
		}
	})
	csd.HandleJSON("alloc", func(in struct{ MB int }) (int, error) {
		for i := 0; i < in.MB; i++ {
			b := make([]byte, 1<<20)
			b[len(b)-1] = 1
			hold = append(hold, b)
		}
		n := len(hold)
		hold = nil
		return n, nil
	})
	csd.Handle("panic", func([]byte) (any, error) { panic("boom") })
	csd.Handle("exit", func([]byte) (any, error) { os.Exit(3); return nil, nil })
	csd.Handle("fail", func([]byte) (any, error) {
		return nil, &csd.Error{Name: "bad_input", Message: "nope"}
	})
	csd.Handle("plainfail", func([]byte) (any, error) { return nil, errors.New("plain") })
	csd.Handle("unencodable", func([]byte) (any, error) { return func() {}, nil })
	csd.Handle("functions", func([]byte) (any, error) { return csd.Functions(), nil })

	csd.HandleJSON("fingerprint", func(in csd.FingerprintInput) (csd.FingerprintResult, error) {
		if strings.Contains(in.Text, "BADCONF") {
			return csd.FingerprintResult{Matched: true, Confidence: 7}, nil
		}
		return csd.FingerprintResult{Matched: strings.Contains(in.Text, "KS"), Vendor: "ks", Confidence: 0.5}, nil
	})
	csd.HandleJSON("pcap_begin", func(struct{}) (csd.PCAPBeginResult, error) {
		pcapLines = 0
		return csd.PCAPBeginResult{LinkType: 1}, nil
	})
	csd.HandleJSON("pcap_chunk", func(in csd.PCAPChunkInput) (csd.PCAPChunkResult, error) {
		var res csd.PCAPChunkResult
		for _, line := range strings.Split(in.Text, "\n") {
			if !strings.HasPrefix(line, "PKT ") {
				continue
			}
			pcapLines++
			b, err := hex.DecodeString(strings.TrimSpace(line[4:]))
			if err != nil {
				return res, err
			}
			res.Packets = append(res.Packets, csd.PCAPPacket{TSNS: int64(pcapLines) * 1e9, Data: b})
		}
		return res, nil
	})
	csd.HandleJSON("pcap_end", func(struct{}) (csd.PCAPChunkResult, error) {
		// emit one trailer packet carrying the total count
		return csd.PCAPChunkResult{Packets: []csd.PCAPPacket{{TSNS: 0, Data: []byte{byte(pcapLines)}, OrigLen: 60}}}, nil
	})
	csd.HandleJSON("parse_events", func(in csd.ParseEventsInput) (csd.ParseEventsResult, error) {
		var res csd.ParseEventsResult
		for i, l := range in.Lines {
			if strings.Contains(l, "LINK DOWN") {
				res.Events = append(res.Events, csd.ParsedEvent{Type: "link_down", Severity: "warning", Message: l, Line: i + 1})
			}
			if strings.Contains(l, "BADTYPE") {
				res.Events = append(res.Events, csd.ParsedEvent{Type: "Bad Type!", Message: l})
			}
		}
		return res, nil
	})
	csd.HandleJSON("workflow_steps", func(struct{}) (csd.WorkflowStepsResult, error) {
		return csd.WorkflowStepsResult{Steps: []csd.StepDef{{Name: "say_hello", Description: "sends hello"}}}, nil
	})
	csd.HandleJSON("workflow_run", func(in csd.WorkflowRunInput) (csd.WorkflowRunResult, error) {
		if err := csd.SerialSend(in.SessionID, "hello\n"); err != nil {
			return csd.WorkflowRunResult{}, err
		}
		return csd.WorkflowRunResult{Output: map[string]any{"step": in.Step, "sent": true}}, nil
	})
	csd.HandleJSON("risk_rules", func(struct{}) (csd.RiskRulesResult, error) {
		return csd.RiskRulesResult{Rules: []csd.RiskRule{{ID: "erase", Name: "erase", Pattern: `^erase\b`, Action: "block"}}}, nil
	})
	csd.HandleJSON("mcp_tools", func(struct{}) (csd.MCPToolsResult, error) {
		return csd.MCPToolsResult{Tools: []csd.MCPTool{{Name: "shout", Description: "upper-cases text"}}}, nil
	})
	csd.HandleJSON("mcp_call", func(in csd.MCPCallInput) (csd.MCPCallResult, error) {
		s, _ := in.Arguments["text"].(string)
		return csd.MCPCallResult{Text: strings.ToUpper(s)}, nil
	})
}

func main() {}
