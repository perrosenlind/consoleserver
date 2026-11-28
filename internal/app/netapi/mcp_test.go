package netapi

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var mcpPrincipal = contracts.Principal{Name: "anonymous", Source: contracts.SourceMCP, ClientID: "m-1", Remote: "198.51.100.30:5000"}

func toolMap(t *testing.T, h *Handler, opts MCPOptions) map[string]mcp.Tool {
	t.Helper()
	srv := mcp.NewServer(mcp.Options{})
	p := h.MCPTools(opts)
	if err := srv.Register(p); err != nil {
		t.Fatal(err)
	}
	m := map[string]mcp.Tool{}
	for _, tl := range p.Tools() {
		m[tl.Name] = tl
	}
	return m
}

func callTool(t *testing.T, tools map[string]mcp.Tool, name, args string) (*mcp.Result, error) {
	t.Helper()
	tl, ok := tools[name]
	if !ok {
		t.Fatalf("tool %s not registered", name)
	}
	return tl.Handler(context.Background(), mcp.Call{Principal: mcpPrincipal, Args: json.RawMessage(args)})
}

func structured(t *testing.T, r *mcp.Result) map[string]any {
	t.Helper()
	b, _ := json.Marshal(r.StructuredContent)
	m := map[string]any{}
	_ = json.Unmarshal(b, &m)
	return m
}

// TestMCPDefaultPolicy is ADR-024's verification: with default options no
// tool changes interfaces, services or NAT, or confirms a change.
func TestMCPDefaultPolicy(t *testing.T) {
	e := newEnv(t, nil)
	tools := toolMap(t, e.h, MCPOptions{})
	names := make([]string, 0, len(tools))
	for n := range tools {
		names = append(names, n)
		if g := ToolGroup(n); g != GroupNetworkTools && g != GroupCaptures {
			t.Errorf("%s in group %q enabled by default", n, g)
		}
	}
	sort.Strings(names)
	want := "convert_console_to_pcap,dns_lookup,list_captures,list_interfaces,list_neighbors,ping,start_capture,stop_capture,tcp_test,traceroute,trigger_capture"
	if strings.Join(names, ",") != want {
		t.Fatalf("tools %v", names)
	}
	for _, n := range []string{"ping", "traceroute", "dns_lookup", "tcp_test"} {
		var s struct {
			Required []string `json:"required"`
		}
		_ = json.Unmarshal(tools[n].InputSchema, &s)
		if !strings.Contains(strings.Join(s.Required, ","), "interface") {
			t.Errorf("%s: interface not required", n)
		}
	}
	all := toolMap(t, e.h, MCPOptions{NetworkServices: true, NetworkConfig: true})
	for _, n := range []string{"configure_interface", "confirm_network_change", "list_network_services", "start_dhcp_dns", "stop_dhcp_dns", "stop_wifi_ap", "set_nat_rule"} {
		if _, ok := all[n]; !ok {
			t.Errorf("%s missing with options", n)
		}
		if ToolGroup(n) == "" {
			t.Errorf("%s has no group", n)
		}
	}
	if ToolGroup("list_adapters") != "" {
		t.Fatal("foreign tool grouped")
	}
}

func TestMCPNetworkTools(t *testing.T) {
	e := newEnv(t, nil)
	toolFixtures(e)
	e.agent.on("GET /agent/v1/network/interfaces", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"items": []any{map[string]any{"name": "eth0", "kind": "ethernet", "management": true, "addrs": []string{"192.0.2.10/24"}, "oper_state": "up"},
			map[string]any{"name": "eth1", "kind": "usb-ethernet"}}})
	})
	e.agent.on("GET /agent/v1/network/tools/neighbors", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"items": []any{map[string]any{"link": "eth1", "ip": "192.0.2.1", "state": "reachable"}}})
	})
	tools := toolMap(t, e.h, MCPOptions{})

	r, err := callTool(t, tools, "list_interfaces", `{}`)
	ifs := structured(t, r)["interfaces"].([]any)
	if err != nil || len(ifs) != 2 || ifs[0].(map[string]any)["role"] != "management" || ifs[1].(map[string]any)["addresses"] == nil {
		t.Fatalf("%v %v", ifs, err)
	}
	r, err = callTool(t, tools, "ping", `{"target":"192.0.2.1","interface":"eth1","count":2,"timeout_ms":1500}`)
	if err != nil {
		t.Fatal(err)
	}
	s := structured(t, r)
	if s["received"] != 1.0 || s["rtt_avg_ms"] != 1.2 || len(s["lines"].([]any)) != 2 || s["interface"] != "eth1" {
		t.Fatalf("%v", s)
	}
	got := e.agent.last(t)
	if b := got.jsonBody(t); b["timeout"] != "1.5s" || b["iface"] != "eth1" || b["count"] != 2.0 {
		t.Fatalf("%v", b)
	}
	if got.Header.Get(agentclient.HeaderMgmtPeers) != "198.51.100.30" {
		t.Fatalf("peers %q", got.Header.Get(agentclient.HeaderMgmtPeers))
	}
	r, err = callTool(t, tools, "ping", `{"target":"192.0.2.1","interface":"auto"}`)
	if err != nil || structured(t, r)["interface"] != "auto (kernel route lookup)" || e.agent.last(t).jsonBody(t)["iface"] != nil {
		t.Fatal(err)
	}
	r, err = callTool(t, tools, "traceroute", `{"target":"198.51.100.1","interface":"eth1","max_hops":5,"protocol":"udp"}`)
	if err != nil || structured(t, r)["reached"] != true || len(structured(t, r)["hops"].([]any)) != 3 {
		t.Fatal(err)
	}
	r, err = callTool(t, tools, "dns_lookup", `{"name":"example.com","type":"a","interface":"eth1"}`)
	if err != nil || structured(t, r)["rcode"] != "NOERROR" || e.agent.last(t).jsonBody(t)["type"] != "A" {
		t.Fatal(err)
	}
	r, err = callTool(t, tools, "list_neighbors", `{"interface":"eth1"}`)
	if err != nil || len(structured(t, r)["neighbors"].([]any)) != 1 || e.agent.last(t).Query["iface"][0] != "eth1" {
		t.Fatal(err)
	}
	r, err = callTool(t, tools, "tcp_test", `{"host":"192.0.2.1","port":22,"interface":"eth1"}`)
	if s := structured(t, r); err != nil || s["open"] != false || s["error"] != "connection refused" || e.agent.last(t).jsonBody(t)["timeout"] != "3s" {
		t.Fatalf("%v %v", s, err)
	}

	n := e.agent.count()
	invalid := map[string]string{
		"list_interfaces": `{"x":1}`,
		"ping":            `{"target":"192.0.2.1","interface":"eth1","count":21}`,
		"traceroute":      `{"target":"192.0.2.1","interface":"eth1","protocol":"icmp"}`,
		"dns_lookup":      `{"name":"example.com"}`,
		"tcp_test":        `{"host":"192.0.2.1","port":0,"interface":"eth1"}`,
		"list_neighbors":  `{"interface":"../x"}`,
	}
	for name, args := range invalid {
		if _, err := callTool(t, tools, name, args); !mcp.IsInvalidParams(err) {
			t.Errorf("%s %s: %v", name, args, err)
		}
	}
	more := [][2]string{
		{"ping", `{"interface":"eth1"}`}, {"ping", `{"target":"x"}`}, {"ping", `{"target":"x","interface":"eth/1"}`},
		{"ping", `{"target":"x","interface":"eth1","timeout_ms":20000}`}, {"traceroute", `{"interface":"eth1"}`},
		{"traceroute", `{"target":"x"}`}, {"traceroute", `{"target":"x","interface":"eth1","max_hops":65}`},
		{"dns_lookup", `{"interface":"eth1"}`}, {"tcp_test", `{"host":"x","port":1}`},
		{"tcp_test", `{"host":"x","port":1,"interface":"eth1","timeout_ms":-1}`}, {"ping", `[]`}, {"traceroute", `[]`},
		{"dns_lookup", `[]`}, {"list_neighbors", `[]`}, {"tcp_test", `[]`},
	}
	for _, c := range more {
		if _, err := callTool(t, tools, c[0], c[1]); !mcp.IsInvalidParams(err) {
			t.Errorf("%s %s: %v", c[0], c[1], err)
		}
	}
	if e.agent.count() != n {
		t.Fatal("invalid calls reached the agent")
	}
	// Agent errors come back as tool errors (not params errors).
	for _, k := range []string{"GET /agent/v1/network/interfaces", "POST /agent/v1/network/tools/ping", "POST /agent/v1/network/tools/traceroute",
		"POST /agent/v1/network/tools/dns", "GET /agent/v1/network/tools/neighbors", "POST /agent/v1/network/tools/tcp-test"} {
		e.agent.on(k, agentErr(503, contracts.ErrUnavailable, "down", nil))
	}
	for name, args := range map[string]string{"list_interfaces": `{}`, "ping": `{"target":"x","interface":"eth1"}`,
		"traceroute": `{"target":"x","interface":"eth1"}`, "dns_lookup": `{"name":"x","interface":"eth1"}`,
		"list_neighbors": `{}`, "tcp_test": `{"host":"x","port":1,"interface":"eth1"}`} {
		if _, err := callTool(t, tools, name, args); !isCode(err, contracts.ErrUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMCPAuthzAndNoAgent(t *testing.T) {
	e := newEnv(t, func(d *Deps) {
		d.Authz = authz.Func(func(p contracts.Principal, action, res string) error {
			if p.Source == contracts.SourceMCP && action != ActNetworkRead {
				return contracts.Errf(contracts.ErrForbidden, "no")
			}
			return nil
		})
	})
	tools := toolMap(t, e.h, MCPOptions{})
	for name, args := range map[string]string{"ping": `{"target":"x","interface":"eth1"}`, "list_captures": `{}`,
		"start_capture": `{"interface":"eth1"}`, "stop_capture": `{"capture_id":"c1"}`, "trigger_capture": `{"capture_id":"c1"}`,
		"convert_console_to_pcap": `{"session_id":"s1"}`, "traceroute": `{"target":"x","interface":"eth1"}`,
		"dns_lookup": `{"name":"x","interface":"eth1"}`, "tcp_test": `{"host":"x","port":1,"interface":"eth1"}`} {
		if _, err := callTool(t, tools, name, args); !isCode(err, contracts.ErrForbidden) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if e.agent.count() != 0 {
		t.Fatal("denied calls reached the agent")
	}
	e2 := newEnv(t, func(d *Deps) { d.Agent = nil })
	tools = toolMap(t, e2.h, MCPOptions{})
	if _, err := callTool(t, tools, "list_interfaces", `{}`); !isCode(err, contracts.ErrUnavailable) {
		t.Fatal(err)
	}
	if _, err := callTool(t, tools, "list_neighbors", `{}`); !isCode(err, contracts.ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestMCPCaptures(t *testing.T) {
	e := newEnv(t, nil)
	e.agent.on("GET /agent/v1/pcap/captures", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"items": []any{
			map[string]any{"state": "completed", "file": "c1.pcap", "bytes": 24, "stop_reason": "duration", "ended_at": "2026-11-28T10:00:00Z", "spec": map[string]any{"id": "c1", "interface": "eth1"}},
			map[string]any{"state": "failed", "error": "tcpdump exited", "spec": map[string]any{"id": "c2", "interface": "eth1"}}}})
	})
	e.agent.on("GET /agent/v1/pcap/rings", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"items": []any{map[string]any{"state": "done", "triggered_at": "2026-11-28T10:00:00Z", "error": "x",
			"spec":    map[string]any{"id": "r1", "interface": "eth1", "pre_window": "1m0s"},
			"outputs": []any{map[string]any{"file": "r1-a.pcap"}, map[string]any{"file": "r1-b.pcap"}, map[string]any{"file": "bad.pcap", "error": "merge"}}}}})
	})
	ringResp := func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"state": "armed", "spec": map[string]any{"id": "r9", "interface": "eth1", "pre_window": "30s"}})
	}
	e.agent.on("POST /agent/v1/pcap/rings", ringResp)
	e.agent.on("POST /agent/v1/pcap/rings/r9/trigger", ringResp)
	e.agent.on("POST /agent/v1/pcap/rings/r9/stop", ringResp)
	e.agent.on("POST /agent/v1/pcap/captures/r9/stop", agentErr(404, contracts.ErrNotFound, "no capture", nil))
	e.agent.on("POST /agent/v1/pcap/captures/c1/stop", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"state": "stopped", "file": "c1.pcap", "spec": map[string]any{"id": "c1"}})
	})
	tools := toolMap(t, e.h, MCPOptions{})

	r, err := callTool(t, tools, "list_captures", `{}`)
	cs := structured(t, r)["captures"].([]any)
	if err != nil || len(cs) != 3 {
		t.Fatalf("%v %v", cs, err)
	}
	c1, ring := cs[0].(map[string]any), cs[2].(map[string]any)
	if c1["file_path"] != "pcap/c1.pcap" || ring["mode"] != "ring" || ring["file_path"] != "pcap/r1-b.pcap" || ring["pre_trigger_ms"] != 60000.0 {
		t.Fatalf("%v / %v", c1, ring)
	}
	r, _ = callTool(t, tools, "list_captures", `{"state":"done"}`)
	if len(structured(t, r)["captures"].([]any)) != 1 {
		t.Fatal("state filter")
	}
	r, err = callTool(t, tools, "start_capture", `{"interface":"eth1","filter":"icmp","duration_limit_ms":60000,"size_limit_bytes":1000000}`)
	if err != nil || structured(t, r)["mode"] != "live" {
		t.Fatal(err)
	}
	b := e.agent.last(t).jsonBody(t)
	if b["duration"] != "1m0s" || b["max_bytes"] != 1e6 || b["background"] != nil || !strings.HasPrefix(b["id"].(string), "mcp-") {
		t.Fatalf("%v", b)
	}
	r, err = callTool(t, tools, "start_capture", `{"interface":"eth1","mode":"ring","pre_trigger_ms":30000,"post_trigger_ms":10000}`)
	if err != nil || structured(t, r)["capture_id"] != "r9" {
		t.Fatal(err)
	}
	if b := e.agent.last(t).jsonBody(t); b["pre_window"] != "30s" || b["post_window"] != "10s" || e.agent.last(t).Path != "/agent/v1/pcap/rings" {
		t.Fatalf("%v", b)
	}
	if r, err := callTool(t, tools, "stop_capture", `{"capture_id":"c1"}`); err != nil || structured(t, r)["state"] != "stopped" {
		t.Fatal(err)
	}
	if r, err := callTool(t, tools, "stop_capture", `{"capture_id":"r9"}`); err != nil || structured(t, r)["mode"] != "ring" {
		t.Fatal(err)
	}
	if r, err := callTool(t, tools, "trigger_capture", `{"capture_id":"r9"}`); err != nil || structured(t, r)["capture_id"] != "r9" {
		t.Fatal(err)
	}
	for _, args := range []string{`{}`, `{"interface":"auto"}`, `{"interface":"eth1","mode":"x"}`, `{"interface":"eth1","pre_trigger_ms":1}`,
		`{"interface":"eth1","mode":"ring","duration_limit_ms":1}`, `{"interface":"eth1","duration_limit_ms":90000000}`,
		`{"interface":"eth1","mode":"ring","pre_trigger_ms":4000000}`, `{"interface":"eth1","mode":"ring","post_trigger_ms":4000000}`,
		`{"interface":"eth1","size_limit_bytes":-1}`, `[]`} {
		if _, err := callTool(t, tools, "start_capture", args); !mcp.IsInvalidParams(err) {
			t.Errorf("start_capture %s: %v", args, err)
		}
	}
	for _, name := range []string{"stop_capture", "trigger_capture"} {
		if _, err := callTool(t, tools, name, `{"capture_id":"../x"}`); !mcp.IsInvalidParams(err) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := callTool(t, tools, "list_captures", `[]`); !mcp.IsInvalidParams(err) {
		t.Fatal(err)
	}
	// Errors from the agent.
	e.agent.on("POST /agent/v1/pcap/captures/c1/stop", agentErr(500, contracts.ErrInternal, "x", nil))
	e.agent.on("POST /agent/v1/pcap/rings/r9/stop", agentErr(404, contracts.ErrNotFound, "x", nil))
	e.agent.on("POST /agent/v1/pcap/rings/r9/trigger", agentErr(409, contracts.ErrConflict, "not armed", nil))
	e.agent.on("POST /agent/v1/pcap/captures", agentErr(429, contracts.ErrResourceLimit, "quota", nil))
	e.agent.on("POST /agent/v1/pcap/rings", agentErr(429, contracts.ErrResourceLimit, "quota", nil))
	e.agent.on("GET /agent/v1/pcap/rings", agentErr(503, contracts.ErrUnavailable, "x", nil))
	for _, c := range [][3]string{{"stop_capture", `{"capture_id":"c1"}`, "internal"}, {"stop_capture", `{"capture_id":"r9"}`, "not_found"},
		{"trigger_capture", `{"capture_id":"r9"}`, "conflict"}, {"start_capture", `{"interface":"eth1"}`, "resource_limit"},
		{"start_capture", `{"interface":"eth1","mode":"ring"}`, "resource_limit"}, {"list_captures", `{}`, "unavailable"}} {
		if _, err := callTool(t, tools, c[0], c[1]); !isCode(err, contracts.ErrorCode(c[2])) {
			t.Errorf("%v: %v", c, err)
		}
	}
	e.agent.on("GET /agent/v1/pcap/captures", agentErr(503, contracts.ErrUnavailable, "x", nil))
	if _, err := callTool(t, tools, "list_captures", `{}`); !isCode(err, contracts.ErrUnavailable) {
		t.Fatal(err)
	}
}

func TestMCPConvert(t *testing.T) {
	e := newEnv(t, nil)
	e.logs.text = readTestdata(t, "fortigate_v6_any.txt")
	tools := toolMap(t, e.h, MCPOptions{})
	r, err := callTool(t, tools, "convert_console_to_pcap", `{"session_id":"s1","from":"2026-11-28T09:00:00Z","converter":"fortigate.sniffer","format":"pcap","name":"mcp-run"}`)
	if err != nil {
		t.Fatal(err)
	}
	s := structured(t, r)
	if s["file_path"] != "pcap/mcp-run.pcap" || s["packets"] != 2.0 || s["skipped_lines"] != 0.0 {
		t.Fatalf("%v", s)
	}
	if _, err := callTool(t, tools, "convert_console_to_pcap", `{}`); !mcp.IsInvalidParams(err) {
		t.Fatal(err)
	}
	if _, err := callTool(t, tools, "convert_console_to_pcap", `{"session_id":"s1","x":1}`); !mcp.IsInvalidParams(err) {
		t.Fatal(err)
	}
	if _, err := callTool(t, tools, "convert_console_to_pcap", `{"session_id":"s1","name":"mcp-run","format":"pcap"}`); !isCode(err, contracts.ErrConflict) {
		t.Fatal(err)
	}
}

func TestMCPOptionalGroups(t *testing.T) {
	e := newEnv(t, nil)
	pending := map[string]any{"applied": true, "pending": true, "transaction": map[string]any{"id": "tx1", "state": "pending"}}
	for _, k := range []string{"PUT /agent/v1/network/interfaces/eth0/static", "POST /agent/v1/network/interfaces/eth0/dhcp", "PUT /agent/v1/network/interfaces/eth0/link"} {
		e.agent.on(k, func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, pending) })
	}
	e.agent.on("DELETE /agent/v1/services/dnsmasq/d1", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	e.agent.on("DELETE /agent/v1/services/nat/n1", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	e.agent.on("DELETE /agent/v1/services/wifiap/w9", agentErr(404, contracts.ErrNotFound, "no ap", nil))
	tools := toolMap(t, e.h, MCPOptions{NetworkServices: true, NetworkConfig: true})

	r, err := callTool(t, tools, "configure_interface", `{"interface":"eth0","mode":"static","addresses":["192.0.2.10/24"],"gateway":"192.0.2.1","revert_after_ms":30000}`)
	if err != nil || structured(t, r)["pending"] != true {
		t.Fatal(err)
	}
	got := e.agent.last(t)
	if b := got.jsonBody(t); b["revert_after"] != "30s" || b["gateway"] != "192.0.2.1" || got.Header.Get(agentclient.HeaderMgmtPeers) != "198.51.100.30" {
		t.Fatalf("%v %v", b, got.Header)
	}
	n := e.agent.count()
	if _, err := callTool(t, tools, "configure_interface", `{"interface":"eth0","mode":"dhcp"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := callTool(t, tools, "configure_interface", `{"interface":"eth0","mode":"link","up":true}`); err != nil {
		t.Fatal(err)
	}
	if e.agent.count() != n+2 {
		t.Fatal("configure_interface must make exactly one agent call (never auto-confirm)")
	}
	if _, err := callTool(t, tools, "confirm_network_change", `{"transaction_id":"tx1","action":"revert"}`); err != nil || e.agent.last(t).Path != "/agent/v1/network/transactions/tx1/revert" {
		t.Fatal(err)
	}
	for _, args := range []string{`{"interface":"eth0","mode":"static"}`, `{"interface":"eth0","mode":"link"}`, `{"interface":"eth0","mode":"x"}`,
		`{"interface":"","mode":"dhcp"}`, `{"interface":"eth0","mode":"dhcp","revert_after_ms":5}`, `[]`} {
		if _, err := callTool(t, tools, "configure_interface", args); !mcp.IsInvalidParams(err) {
			t.Errorf("%s: %v", args, err)
		}
	}
	for _, args := range []string{`{"transaction_id":"tx1","action":"keep"}`, `{"action":"confirm"}`, `[]`} {
		if _, err := callTool(t, tools, "confirm_network_change", args); !mcp.IsInvalidParams(err) {
			t.Errorf("%s: %v", args, err)
		}
	}

	if r, err := callTool(t, tools, "list_network_services", `{}`); err != nil || structured(t, r)["ok"] != true {
		t.Fatal(err)
	}
	if _, err := callTool(t, tools, "start_dhcp_dns", `{"spec":{"id":"d1","interface":"eth1"}}`); err != nil || e.agent.last(t).jsonBody(t)["id"] != "d1" {
		t.Fatal(err)
	}
	if _, err := callTool(t, tools, "stop_dhcp_dns", `{"id":"d1"}`); err != nil || e.agent.last(t).Method != "DELETE" {
		t.Fatal(err)
	}
	if _, err := callTool(t, tools, "stop_wifi_ap", `{"id":"w9"}`); !isCode(err, contracts.ErrNotFound) {
		t.Fatal(err)
	}
	if _, err := callTool(t, tools, "set_nat_rule", `{"rule":{"id":"n1","to":"eth0","masquerade":true}}`); err != nil {
		t.Fatal(err)
	}
	if r, err := callTool(t, tools, "set_nat_rule", `{"delete_id":"n1"}`); err != nil || structured(t, r)["deleted"] != "n1" {
		t.Fatal(err)
	}
	bad := [][2]string{{"list_network_services", `{"x":1}`}, {"start_dhcp_dns", `{}`}, {"start_dhcp_dns", `[]`}, {"stop_dhcp_dns", `{}`},
		{"stop_dhcp_dns", `{"id":"../x"}`}, {"set_nat_rule", `{}`}, {"set_nat_rule", `{"rule":{},"delete_id":"x"}`},
		{"set_nat_rule", `{"delete_id":"../x"}`}, {"set_nat_rule", `[]`}}
	for _, c := range bad {
		if _, err := callTool(t, tools, c[0], c[1]); !mcp.IsInvalidParams(err) {
			t.Errorf("%v: %v", c, err)
		}
	}
	// Agent failure and no-agent paths.
	e.agent.on("GET /agent/v1/services", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{bad")) })
	if _, err := callTool(t, tools, "list_network_services", `{}`); !isCode(err, contracts.ErrInternal) {
		t.Fatal(err)
	}
	e.agent.on("POST /agent/v1/services/nat", agentErr(409, contracts.ErrConflict, "x", nil))
	e.agent.on("POST /agent/v1/services/dnsmasq", agentErr(409, contracts.ErrConflict, "dhcp on management interface", nil))
	e.agent.on("DELETE /agent/v1/services/nat/n2", agentErr(404, contracts.ErrNotFound, "x", nil))
	e.agent.on("POST /agent/v1/network/transactions/tx2/confirm", agentErr(404, contracts.ErrNotFound, "x", nil))
	e.agent.on("POST /agent/v1/network/interfaces/eth9/dhcp", agentErr(409, contracts.ErrConflict, "pending", map[string]any{"transaction_id": "tx1"}))
	for _, c := range [][2]string{{"set_nat_rule", `{"rule":{"id":"n1"}}`}, {"set_nat_rule", `{"delete_id":"n2"}`},
		{"start_dhcp_dns", `{"spec":{"id":"d1"}}`}, {"confirm_network_change", `{"transaction_id":"tx2","action":"confirm"}`},
		{"configure_interface", `{"interface":"eth9","mode":"dhcp"}`}} {
		if _, err := callTool(t, tools, c[0], c[1]); err == nil || mcp.IsInvalidParams(err) {
			t.Errorf("%v: %v", c, err)
		}
	}
	e.srv.Close()
	if _, err := callTool(t, tools, "stop_dhcp_dns", `{"id":"d1"}`); !isCode(err, contracts.ErrUnavailable) {
		t.Fatal(err)
	}
	e2 := newEnv(t, func(d *Deps) { d.Agent = nil })
	tools = toolMap(t, e2.h, MCPOptions{NetworkServices: true, NetworkConfig: true})
	for _, c := range [][2]string{{"list_network_services", `{}`}, {"start_dhcp_dns", `{"spec":{}}`}, {"set_nat_rule", `{"delete_id":"x"}`},
		{"set_nat_rule", `{"rule":{}}`}, {"configure_interface", `{"interface":"eth0","mode":"dhcp"}`},
		{"confirm_network_change", `{"transaction_id":"t","action":"confirm"}`}, {"stop_capture", `{"capture_id":"c"}`}} {
		if _, err := callTool(t, tools, c[0], c[1]); !isCode(err, contracts.ErrUnavailable) {
			t.Errorf("%v: %v", c, err)
		}
	}
}
