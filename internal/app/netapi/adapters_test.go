package netapi

import (
	"context"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/trigger"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func toolFixtures(e *env) {
	e.agent.on("POST /agent/v1/network/tools/ping", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"events": []any{map[string]any{"type": "reply", "seq": 1, "from": "192.0.2.1", "bytes": 64, "rtt_ms": 1.2},
			map[string]any{"type": "timeout", "seq": 2}},
			"summary": map[string]any{"host": "192.0.2.1", "addr": "192.0.2.1", "sent": 2, "received": 1, "loss_pct": 50, "min_ms": 1.2, "avg_ms": 1.2, "max_ms": 1.2}})
	})
	e.agent.on("POST /agent/v1/network/tools/traceroute", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"events": []any{map[string]any{"ttl": 1, "addr": "192.0.2.254", "rtt_ms": 0.5},
			map[string]any{"ttl": 2, "timeout": true}, map[string]any{"ttl": 3, "addr": "198.51.100.1", "note": "!H"}},
			"summary": map[string]any{"host": "198.51.100.1", "hops": 3, "reached": true}})
	})
	e.agent.on("POST /agent/v1/network/tools/dns", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"events": []any{}, "summary": map[string]any{"name": "example.com.", "qtype": "A", "server": "192.0.2.53:53",
			"rcode": "NOERROR", "records": []any{map[string]any{"section": "answer", "name": "example.com.", "rr_type": "A", "ttl": 60, "data": "192.0.2.80"}}}})
	})
	e.agent.on("POST /agent/v1/network/tools/tcp-test", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"host": "192.0.2.1", "port": 22, "open": false, "result": "refused", "error": "connection refused"})
	})
}

func TestToolRunner(t *testing.T) {
	e := newEnv(t, nil)
	toolFixtures(e)
	tr := NewToolRunner(e.h.d.Agent)
	ctx := context.Background()
	p := contracts.Principal{Name: "anonymous", Source: contracts.SourceWorkflow}

	res, err := tr.RunTool(ctx, workflow.ToolRequest{Tool: "ping", Target: "192.0.2.1", Interface: "auto", Args: map[string]any{"count": 2.0, "size": "64"},
		Timeout: time.Second, Principal: p})
	if err != nil || !res.Success || !strings.Contains(res.Output, "1 received") || res.Data["sent"] != 2.0 {
		t.Fatalf("%+v %v", res, err)
	}
	b := e.agent.last(t).jsonBody(t)
	if b["iface"] != nil || b["count"] != 2.0 || b["size"] != 64.0 || b["timeout"] != "1s" {
		t.Fatalf("ping body %v", b)
	}
	if !strings.Contains(e.agent.last(t).Header.Get("X-CSD-Principal"), "WORKFLOW") {
		t.Fatal("principal not forwarded")
	}
	res, err = tr.RunTool(ctx, workflow.ToolRequest{Tool: "traceroute", Target: "198.51.100.1", Interface: "eth1", Args: map[string]any{"max_hops": 5}})
	if err != nil || !res.Success || !strings.Contains(res.Output, " 2 *") || !strings.Contains(res.Output, "!H") {
		t.Fatalf("%+v %v", res, err)
	}
	if e.agent.last(t).jsonBody(t)["iface"] != "eth1" {
		t.Fatal("iface")
	}
	res, err = tr.RunTool(ctx, workflow.ToolRequest{Tool: "dns", Target: "ignored", Args: map[string]any{"name": "example.com", "type": "A"}})
	if err != nil || !res.Success || !strings.Contains(res.Output, "192.0.2.80") || e.agent.last(t).jsonBody(t)["name"] != "example.com" {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = tr.RunTool(ctx, workflow.ToolRequest{Tool: "port_check", Target: "192.0.2.1:22", Timeout: time.Minute})
	if err != nil || res.Success || !strings.Contains(res.Output, "refused") {
		t.Fatalf("%+v %v", res, err)
	}
	if b := e.agent.last(t).jsonBody(t); b["port"] != 22.0 || b["host"] != "192.0.2.1" || b["timeout"] != "30s" {
		t.Fatalf("tcp body %v", b)
	}
	if _, err := tr.RunTool(ctx, workflow.ToolRequest{Tool: "tcp_test", Target: "192.0.2.1", Args: map[string]any{"port": json.Number("22")}}); err != nil {
		t.Fatal(err)
	}
	bad := []workflow.ToolRequest{
		{Tool: "nmap"},
		{Tool: "ping", Args: map[string]any{"count": 1.5}},
		{Tool: "ping", Args: map[string]any{"size": true}},
		{Tool: "traceroute", Args: map[string]any{"max_hops": "x"}},
		{Tool: "port_check", Target: "192.0.2.1"},
		{Tool: "port_check", Target: "192.0.2.1:ssh"},
		{Tool: "port_check", Args: map[string]any{"port": json.Number("x")}},
	}
	for _, rq := range bad {
		if _, err := tr.RunTool(ctx, rq); !isCode(err, contracts.ErrInvalid) {
			t.Errorf("%+v: %v", rq, err)
		}
	}
	// Agent errors propagate.
	e.agent.on("POST /agent/v1/network/tools/ping", agentErr(400, contracts.ErrInvalid, "invalid host", nil))
	e.agent.on("POST /agent/v1/network/tools/traceroute", agentErr(503, contracts.ErrUnavailable, "no traceroute", nil))
	e.agent.on("POST /agent/v1/network/tools/dns", agentErr(400, contracts.ErrInvalid, "bad", nil))
	e.agent.on("POST /agent/v1/network/tools/tcp-test", agentErr(400, contracts.ErrInvalid, "bad", nil))
	for _, tool := range []string{"ping", "traceroute", "dns", "port_check"} {
		if _, err := tr.RunTool(ctx, workflow.ToolRequest{Tool: tool, Target: "192.0.2.1:22"}); err == nil {
			t.Errorf("%s: agent error swallowed", tool)
		}
	}
	if _, err := (*ToolRunner)(nil).RunTool(ctx, workflow.ToolRequest{Tool: "ping"}); !isCode(err, contracts.ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestConfigPing(t *testing.T) {
	e := newEnv(t, nil)
	toolFixtures(e)
	tr := NewToolRunner(e.h.d.Agent)
	r, err := tr.Ping(context.Background(), "192.0.2.1", 500, 30*time.Second)
	if err != nil || r.Sent != 2 || r.Received != 1 || r.RTT != 1200*time.Microsecond {
		t.Fatalf("%+v %v", r, err)
	}
	if b := e.agent.last(t).jsonBody(t); b["count"] != 100.0 || b["timeout"] != "2s" {
		t.Fatalf("%v", b)
	}
	if _, err := tr.Ping(context.Background(), "192.0.2.1", 0, 0); err != nil || e.agent.last(t).jsonBody(t)["count"] != 1.0 {
		t.Fatal(err)
	}
	e.agent.on("POST /agent/v1/network/tools/ping", agentErr(400, contracts.ErrInvalid, "bad", nil))
	if _, err := tr.Ping(context.Background(), "x", 1, time.Second); err == nil {
		t.Fatal("error swallowed")
	}
	if _, err := (*ToolRunner)(nil).Ping(context.Background(), "x", 1, 0); err == nil {
		t.Fatal("nil runner")
	}
}

func TestPcapStarter(t *testing.T) {
	e := newEnv(t, nil)
	e.agent.on("GET /agent/v1/pcap/rings", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"items": []any{
			map[string]any{"state": "done", "spec": map[string]any{"id": "old", "interface": "eth1"}},
			map[string]any{"state": "armed", "spec": map[string]any{"id": "other", "interface": "eth2"}},
			map[string]any{"state": "armed", "spec": map[string]any{"id": "racy", "interface": "eth1"}},
			map[string]any{"state": "armed", "spec": map[string]any{"id": "r1", "interface": "eth1", "filter": "icmp"}},
		}})
	})
	e.agent.on("POST /agent/v1/pcap/rings/racy/trigger", agentErr(409, contracts.ErrConflict, "not armed", nil))
	e.agent.on("POST /agent/v1/pcap/rings/r1/trigger", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"state": "triggered", "spec": map[string]any{"id": "r1"}})
	})
	e.agent.on("POST /agent/v1/pcap/captures", func(w http.ResponseWriter, r *http.Request) {
		var spec map[string]any
		_ = json.NewDecoder(r.Body).Decode(&spec)
		writeJSON(w, 201, map[string]any{"state": "running", "spec": spec})
	})
	s := NewPcapStarter(e.h.d.Agent, e.h.log)
	ctx := context.Background()
	id, err := s.StartPcap(ctx, trigger.PcapRequest{Interface: "eth1", Pre: time.Minute, Post: time.Minute, TriggerID: "t1"})
	if err != nil || id != "r1" {
		t.Fatalf("%q %v", id, err)
	}
	// Filter mismatch → no ring; a capture of the post window instead.
	id, err = s.StartPcap(ctx, trigger.PcapRequest{Interface: "eth1", Filter: "tcp port 22", Pre: time.Minute, MaxBytes: 1000, TriggerID: "trig/01"})
	if err != nil || !regexp.MustCompile(`^trg-trig-01-\d{8}T\d{6}-[0-9a-f]{6}$`).MatchString(id) {
		t.Fatalf("%q %v", id, err)
	}
	b := e.agent.last(t).jsonBody(t)
	if b["duration"] != "5m0s" || b["max_bytes"] != 1000.0 || b["filter"] != "tcp port 22" || b["interface"] != "eth1" {
		t.Fatalf("%v", b)
	}
	if _, err := s.StartPcap(ctx, trigger.PcapRequest{}); !isCode(err, contracts.ErrInvalid) {
		t.Fatal(err)
	}
	e.agent.on("POST /agent/v1/pcap/rings/r1/trigger", agentErr(500, contracts.ErrInternal, "x", nil))
	if _, err := s.StartPcap(ctx, trigger.PcapRequest{Interface: "eth1", Filter: "icmp"}); err == nil {
		t.Fatal("trigger error swallowed")
	}
	e.agent.on("GET /agent/v1/pcap/rings", agentErr(503, contracts.ErrUnavailable, "x", nil))
	if _, err := s.StartPcap(ctx, trigger.PcapRequest{Interface: "eth1"}); err == nil {
		t.Fatal("list error swallowed")
	}
	e.agent.on("GET /agent/v1/pcap/rings", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]any{"items": []any{}}) })
	e.agent.on("POST /agent/v1/pcap/captures", agentErr(429, contracts.ErrResourceLimit, "quota", nil))
	if _, err := s.StartPcap(ctx, trigger.PcapRequest{Interface: "eth1"}); !isCode(err, contracts.ErrResourceLimit) {
		t.Fatal(err)
	}
	if _, err := (*PcapStarter)(nil).StartPcap(ctx, trigger.PcapRequest{}); err == nil {
		t.Fatal("nil starter")
	}
	if NewPcapStarter(nil, nil).log == nil {
		t.Fatal("default logger")
	}
	if id := newCaptureID(strings.Repeat("x", 80)+"!", time.Unix(0, 0)); len(id) > 64 {
		t.Fatalf("id too long %q", id)
	}
	if id := newCaptureID("--", time.Unix(0, 0)); !strings.HasPrefix(id, "cap-") {
		t.Fatalf("%q", id)
	}
}
