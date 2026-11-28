package netapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// MCPOptions selects the optional tool groups (docs/07-mcp.md §3,
// ADR-024). network_tools and captures are always provided; the
// network_services and network_config groups are off unless enabled.
type MCPOptions struct {
	NetworkServices bool // list_network_services, start/stop_dhcp_dns, stop_wifi_ap, set_nat_rule
	NetworkConfig   bool // configure_interface, confirm_network_change
}

// MCP tool groups.
const (
	GroupNetworkTools    = "network_tools"
	GroupCaptures        = "captures"
	GroupNetworkServices = "network_services"
	GroupNetworkConfig   = "network_config"
)

// MCP limits (docs/07 §4.5).
const (
	mcpMaxPing        = 20
	mcpMaxCaptureTime = 24 * time.Hour
	mcpMaxWindow      = time.Hour
)

// MCPTools returns the MCP tool provider.
func (h *Handler) MCPTools(opts MCPOptions) mcp.ToolProvider {
	return mcp.ToolsFunc(func() []mcp.Tool {
		ts := append(h.networkTools(), h.captureTools()...)
		if opts.NetworkServices {
			ts = append(ts, h.serviceTools()...)
		}
		if opts.NetworkConfig {
			ts = append(ts, h.configTools()...)
		}
		return ts
	})
}

// ToolGroup returns the docs/07 §3 group of an MCP tool name ("" if not ours).
func ToolGroup(name string) string {
	switch name {
	case "list_interfaces", "ping", "traceroute", "dns_lookup", "list_neighbors", "tcp_test":
		return GroupNetworkTools
	case "list_captures", "start_capture", "stop_capture", "trigger_capture", "convert_console_to_pcap":
		return GroupCaptures
	case "list_network_services", "start_dhcp_dns", "stop_dhcp_dns", "stop_wifi_ap", "set_nat_rule":
		return GroupNetworkServices
	case "configure_interface", "confirm_network_change":
		return GroupNetworkConfig
	}
	return ""
}

func schema(s string) json.RawMessage {
	if !json.Valid([]byte(s)) {
		panic("netapi: invalid schema JSON: " + s)
	}
	return json.RawMessage(s)
}

func bp(b bool) *bool { return &b }

var (
	annRead  = &mcp.ToolAnnotations{ReadOnlyHint: bp(true), OpenWorldHint: bp(true)}
	annLocal = &mcp.ToolAnnotations{ReadOnlyHint: bp(true), OpenWorldHint: bp(false)}
	annWrite = &mcp.ToolAnnotations{ReadOnlyHint: bp(false), DestructiveHint: bp(false), OpenWorldHint: bp(true)}
	annIdem  = &mcp.ToolAnnotations{ReadOnlyHint: bp(false), DestructiveHint: bp(false), IdempotentHint: bp(true), OpenWorldHint: bp(true)}
	annDestr = &mcp.ToolAnnotations{ReadOnlyHint: bp(false), DestructiveHint: bp(true), OpenWorldHint: bp(true)}
)

const ifaceProp = `"interface":{"type":"string","minLength":1,"maxLength":15,"description":"Source interface name (see list_interfaces), or \"auto\" for the kernel route lookup"}`

func jsonResult(v any) *mcp.Result {
	b, _ := json.MarshalIndent(v, "", "  ")
	return mcp.TextResult(string(b), v)
}

// mcpCall prepares an agent call: authz, agent presence, principal and
// management-peer context (the MCP client's address).
func (h *Handler) mcpCall(ctx context.Context, call mcp.Call, action, id string) (context.Context, error) {
	if err := authz.Allow(h.d.Authz, call.Principal, action, id); err != nil {
		return ctx, err
	}
	if h.d.Agent == nil {
		return ctx, errNotConfigured
	}
	return h.callContext(ctx, call.Principal, nil), nil
}

// needIface validates the mandatory interface argument (§46).
func needIface(s string) (string, error) {
	if s == "" {
		return "", mcp.InvalidParams(`interface is required (an interface name, or "auto")`)
	}
	if s != "auto" && !validSegment(s) {
		return "", mcp.InvalidParams("invalid interface name")
	}
	return autoIface(s), nil
}

func ifaceEcho(s string) string {
	if s == "auto" {
		return "auto (kernel route lookup)"
	}
	return s
}

func msDur(ms, def, maxD time.Duration, field string) (time.Duration, error) {
	if ms == 0 {
		return def, nil
	}
	d := ms * time.Millisecond
	if ms < 0 || d > maxD {
		return 0, mcp.InvalidParams("%s must be 1..%d", field, maxD/time.Millisecond)
	}
	return d, nil
}

func (h *Handler) networkTools() []mcp.Tool {
	return []mcp.Tool{
		{
			Name: "list_interfaces", Title: "List network interfaces",
			Description: "List the host's network interfaces with addresses, link state and whether each is a management interface.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{}}`),
			Annotations: annLocal, Handler: h.mcpListInterfaces,
		},
		{
			Name: "ping", Title: "Ping",
			Description: "Send ICMP echo requests from the given interface and report loss and round-trip times.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["target","interface"],"properties":{` +
				`"target":{"type":"string","minLength":1,"maxLength":253,"description":"Host name or IP"},` + ifaceProp + `,` +
				`"count":{"type":"integer","minimum":1,"maximum":20,"default":4},` +
				`"timeout_ms":{"type":"integer","minimum":1,"maximum":10000,"default":5000,"description":"Per-reply timeout"},` +
				`"size":{"type":"integer","minimum":8,"maximum":1400}}}`),
			OutputSchema: schema(`{"type":"object","properties":{"sent":{"type":"integer"},"received":{"type":"integer"},"loss_pct":{"type":"number"},"rtt_min_ms":{"type":"number"},"rtt_avg_ms":{"type":"number"},"rtt_max_ms":{"type":"number"},"lines":{"type":"array","items":{"type":"string"}},"interface":{"type":"string"}}}`),
			Annotations:  annRead, Handler: h.mcpPing,
		},
		{
			Name: "traceroute", Title: "Traceroute",
			Description: "Trace the route to a host from the given interface (UDP probes).",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["target","interface"],"properties":{` +
				`"target":{"type":"string","minLength":1,"maxLength":253},` + ifaceProp + `,` +
				`"max_hops":{"type":"integer","minimum":1,"maximum":64,"default":30},` +
				`"protocol":{"type":"string","enum":["udp"],"default":"udp"}}}`),
			Annotations: annRead, Handler: h.mcpTraceroute,
		},
		{
			Name: "dns_lookup", Title: "DNS lookup",
			Description: "Resolve a DNS name (A, AAAA, MX, TXT, NS, CNAME, PTR, SOA, SRV, ANY) via the given interface.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["name","interface"],"properties":{` +
				`"name":{"type":"string","minLength":1,"maxLength":253},` +
				`"type":{"type":"string","enum":["A","AAAA","MX","TXT","NS","CNAME","PTR","SOA","SRV","ANY"],"default":"A"},` +
				`"server":{"type":"string","maxLength":64,"description":"Resolver IP or IP:port; default the host's first resolver"},` + ifaceProp + `}}`),
			Annotations: annRead, Handler: h.mcpDNS,
		},
		{
			Name: "list_neighbors", Title: "List ARP/NDP neighbours",
			Description: "List the host's ARP/NDP neighbour table, optionally for one interface.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{"interface":{"type":"string","maxLength":15}}}`),
			Annotations: annLocal, Handler: h.mcpNeighbors,
		},
		{
			Name: "tcp_test", Title: "TCP port test",
			Description: "Attempt one TCP connection to host:port from the given interface.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["host","port","interface"],"properties":{` +
				`"host":{"type":"string","minLength":1,"maxLength":253},"port":{"type":"integer","minimum":1,"maximum":65535},` + ifaceProp + `,` +
				`"timeout_ms":{"type":"integer","minimum":1,"maximum":30000,"default":3000}}}`),
			OutputSchema: schema(`{"type":"object","properties":{"open":{"type":"boolean"},"latency_ms":{"type":"number"},"error":{"type":"string"},"result":{"type":"string"}}}`),
			Annotations:  annRead, Handler: h.mcpTCPTest,
		},
	}
}

func (h *Handler) mcpListInterfaces(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	if err := mcp.DecodeArgs(call.Args, &struct{}{}); err != nil {
		return nil, err
	}
	ctx, err := h.mcpCall(ctx, call, ActNetworkRead, "")
	if err != nil {
		return nil, err
	}
	ifs, err := h.d.Agent.Interfaces(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(ifs))
	for _, i := range ifs {
		role := ""
		if i.Management {
			role = "management"
		}
		addrs := i.Addrs
		if addrs == nil {
			addrs = []string{}
		}
		out = append(out, map[string]any{"name": i.Name, "kind": i.Kind, "role": role, "management": i.Management,
			"addresses": addrs, "state": i.OperState, "admin_up": i.AdminUp, "mac": i.MAC, "mtu": i.MTU})
	}
	return jsonResult(map[string]any{"interfaces": out}), nil
}

func (h *Handler) mcpPing(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		Target    string        `json:"target"`
		Interface string        `json:"interface"`
		Count     int           `json:"count"`
		TimeoutMs time.Duration `json:"timeout_ms"`
		Size      int           `json:"size"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.Target == "" {
		return nil, mcp.InvalidParams("target is required")
	}
	iface, err := needIface(a.Interface)
	if err != nil {
		return nil, err
	}
	if a.Count == 0 {
		a.Count = 4
	}
	if a.Count < 1 || a.Count > mcpMaxPing {
		return nil, mcp.InvalidParams("count must be 1..%d", mcpMaxPing)
	}
	to, err := msDur(a.TimeoutMs, 5*time.Second, maxPerReply, "timeout_ms")
	if err != nil {
		return nil, err
	}
	ctx, err = h.mcpCall(ctx, call, ActNetworkTools, a.Target)
	if err != nil {
		return nil, err
	}
	r, err := h.d.Agent.Ping(ctx, agentclient.PingRequest{Host: a.Target, Iface: iface, Count: a.Count, Timeout: contracts.Duration(to), Size: a.Size})
	if err != nil {
		return nil, err
	}
	lines := make([]string, 0, len(r.Events))
	for _, e := range r.Events {
		if e.Type == "reply" {
			lines = append(lines, fmt.Sprintf("seq=%d from %s: %d bytes time=%.2f ms", e.Seq, e.From, e.Bytes, e.RTTMs))
		} else {
			lines = append(lines, fmt.Sprintf("seq=%d timeout", e.Seq))
		}
	}
	s := r.Summary
	return jsonResult(map[string]any{"target": a.Target, "addr": s.Addr, "interface": ifaceEcho(a.Interface), "sent": s.Sent, "received": s.Received,
		"loss_pct": s.LossPct, "rtt_min_ms": s.MinMs, "rtt_avg_ms": s.AvgMs, "rtt_max_ms": s.MaxMs, "lines": lines}), nil
}

func (h *Handler) mcpTraceroute(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		Target    string `json:"target"`
		Interface string `json:"interface"`
		MaxHops   int    `json:"max_hops"`
		Protocol  string `json:"protocol"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.Target == "" {
		return nil, mcp.InvalidParams("target is required")
	}
	iface, err := needIface(a.Interface)
	if err != nil {
		return nil, err
	}
	if a.Protocol != "" && a.Protocol != "udp" {
		return nil, mcp.InvalidParams(`protocol: only "udp" is supported`)
	}
	if a.MaxHops < 0 || a.MaxHops > 64 {
		return nil, mcp.InvalidParams("max_hops must be 1..64")
	}
	ctx, err = h.mcpCall(ctx, call, ActNetworkTools, a.Target)
	if err != nil {
		return nil, err
	}
	r, err := h.d.Agent.Traceroute(ctx, agentclient.TracerouteRequest{Host: a.Target, Iface: iface, MaxHops: a.MaxHops})
	if err != nil {
		return nil, err
	}
	hops := r.Events
	if hops == nil {
		hops = []agentclient.Hop{}
	}
	return jsonResult(map[string]any{"target": a.Target, "interface": ifaceEcho(a.Interface), "hops": hops,
		"reached": r.Summary.Reached, "truncated": r.Truncated}), nil
}

func (h *Handler) mcpDNS(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		Name      string `json:"name"`
		Type      string `json:"type"`
		Server    string `json:"server"`
		Interface string `json:"interface"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.Name == "" {
		return nil, mcp.InvalidParams("name is required")
	}
	iface, err := needIface(a.Interface)
	if err != nil {
		return nil, err
	}
	ctx, err = h.mcpCall(ctx, call, ActNetworkTools, a.Name)
	if err != nil {
		return nil, err
	}
	r, err := h.d.Agent.DNSLookup(ctx, agentclient.DNSRequest{Name: a.Name, Type: strings.ToUpper(a.Type), Server: a.Server, Iface: iface})
	if err != nil {
		return nil, err
	}
	recs := r.Summary.Records
	if recs == nil {
		recs = []agentclient.DNSRecord{}
	}
	return jsonResult(map[string]any{"name": r.Summary.Name, "type": r.Summary.QType, "server": r.Summary.Server, "rcode": r.Summary.Rcode,
		"rtt_ms": r.Summary.RTTMs, "answers": recs, "interface": ifaceEcho(a.Interface)}), nil
}

func (h *Handler) mcpNeighbors(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		Interface string `json:"interface"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.Interface != "" && !validSegment(a.Interface) {
		return nil, mcp.InvalidParams("invalid interface name")
	}
	ctx, err := h.mcpCall(ctx, call, ActNetworkRead, a.Interface)
	if err != nil {
		return nil, err
	}
	ns, err := h.d.Agent.Neighbors(ctx, a.Interface)
	if err != nil {
		return nil, err
	}
	if ns == nil {
		ns = []agentclient.Neighbor{}
	}
	return jsonResult(map[string]any{"neighbors": ns}), nil
}

func (h *Handler) mcpTCPTest(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		Host      string        `json:"host"`
		Port      int           `json:"port"`
		Interface string        `json:"interface"`
		TimeoutMs time.Duration `json:"timeout_ms"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.Host == "" || a.Port < 1 || a.Port > 65535 {
		return nil, mcp.InvalidParams("host and port (1..65535) are required")
	}
	iface, err := needIface(a.Interface)
	if err != nil {
		return nil, err
	}
	to, err := msDur(a.TimeoutMs, 3*time.Second, 30*time.Second, "timeout_ms")
	if err != nil {
		return nil, err
	}
	ctx, err = h.mcpCall(ctx, call, ActNetworkTools, a.Host)
	if err != nil {
		return nil, err
	}
	r, err := h.d.Agent.TCPTest(ctx, agentclient.TCPTestRequest{Host: a.Host, Port: a.Port, Iface: iface, Timeout: contracts.Duration(to)})
	if err != nil {
		return nil, err
	}
	out := map[string]any{"host": r.Host, "addr": r.Addr, "port": r.Port, "open": r.Open, "latency_ms": r.RTTMs, "result": r.Result,
		"interface": ifaceEcho(a.Interface)}
	if r.Error != "" {
		out["error"] = r.Error
	}
	return jsonResult(out), nil
}

// --- captures -----------------------------------------------------------

const captureIDProp = `"capture_id":{"type":"string","minLength":1,"maxLength":64,"description":"Capture or ring id from list_captures/start_capture"}`

func (h *Handler) captureTools() []mcp.Tool {
	return []mcp.Tool{
		{
			Name: "list_captures", Title: "List packet captures",
			Description: "List live captures and pre-trigger ring captures with their state and file_path (files manager) when written.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{"state":{"type":"string","description":"Filter by state (running, completed, stopped, failed, armed, triggered, done)"}}}`),
			Annotations: annLocal, Handler: h.mcpListCaptures,
		},
		{
			Name: "start_capture", Title: "Start packet capture",
			Description: "Start a tcpdump capture on an interface. mode=live captures until the duration or size limit; mode=ring keeps a rolling " +
				"pre-trigger buffer until trigger_capture. Admission-controlled: resource_limit when over quota.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["interface"],"properties":{` +
				`"interface":{"type":"string","minLength":1,"maxLength":15},` +
				`"filter":{"type":"string","maxLength":1024,"description":"BPF filter"},` +
				`"duration_limit_ms":{"type":"integer","minimum":1,"maximum":86400000},` +
				`"size_limit_bytes":{"type":"integer","minimum":1},` +
				`"mode":{"type":"string","enum":["live","ring"],"default":"live"},` +
				`"pre_trigger_ms":{"type":"integer","minimum":1,"maximum":3600000,"default":60000},` +
				`"post_trigger_ms":{"type":"integer","minimum":0,"maximum":3600000}}}`),
			Annotations: annWrite, Handler: h.mcpStartCapture,
		},
		{
			Name: "stop_capture", Title: "Stop packet capture",
			Description: "Stop a live capture or a ring (a ring is stopped without merging).",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["capture_id"],"properties":{` + captureIDProp + `}}`),
			Annotations: annIdem, Handler: h.mcpStopCapture,
		},
		{
			Name: "trigger_capture", Title: "Trigger ring capture",
			Description: "Trigger an armed ring capture: keep the pre-trigger window, capture the post-trigger window and write the merged file.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["capture_id"],"properties":{` + captureIDProp + `}}`),
			Annotations: annWrite, Handler: h.mcpTriggerCapture,
		},
		{
			Name: "convert_console_to_pcap", Title: "Convert console dump to PCAP",
			Description: "Convert a packet dump printed on a session's console (e.g. FortiGate 'diagnose sniffer packet ... 6', Cisco EPC buffer dump, " +
				"tcpdump -XX) in a session log time range to a capture file under pcap/ in the file manager.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["session_id"],"properties":{` +
				`"session_id":{"type":"string","minLength":1},` +
				`"from":{"type":"string","format":"date-time"},"to":{"type":"string","format":"date-time"},` +
				`"converter":{"type":"string","description":"Parser id, e.g. fortigate.sniffer; default auto-detect"},` +
				`"format":{"type":"string","enum":["pcapng","pcap"],"default":"pcapng"},` +
				`"name":{"type":"string","maxLength":100}}}`),
			OutputSchema: schema(`{"type":"object","properties":{"file_path":{"type":"string"},"packets":{"type":"integer"},"skipped_lines":{"type":"integer"},"warnings":{"type":"array","items":{"type":"string"}}}}`),
			Annotations:  &mcp.ToolAnnotations{ReadOnlyHint: bp(false), DestructiveHint: bp(false), OpenWorldHint: bp(false)},
			Handler:      h.mcpConvert,
		},
	}
}

func filePath(name string) string {
	if name == "" {
		return ""
	}
	return PcapDir + "/" + name
}

func captureView(c agentclient.Capture) map[string]any {
	v := map[string]any{"capture_id": c.Spec.ID, "mode": "live", "interface": c.Spec.Interface, "filter": c.Spec.Filter,
		"state": c.State, "bytes": c.Bytes, "started_at": c.StartedAt}
	if fp := filePath(c.File); fp != "" {
		v["file_path"] = fp
	}
	if !c.EndedAt.IsZero() {
		v["ended_at"] = c.EndedAt
	}
	if c.StopReason != "" {
		v["stop_reason"] = c.StopReason
	}
	if c.Error != "" {
		v["error"] = c.Error
	}
	return v
}

func ringView(r agentclient.Ring) map[string]any {
	v := map[string]any{"capture_id": r.Spec.ID, "mode": "ring", "interface": r.Spec.Interface, "filter": r.Spec.Filter,
		"state": r.State, "started_at": r.StartedAt, "pre_trigger_ms": time.Duration(r.Spec.PreWindow).Milliseconds(),
		"post_trigger_ms": time.Duration(r.Spec.PostWindow).Milliseconds()}
	if !r.TriggeredAt.IsZero() {
		v["triggered_at"] = r.TriggeredAt
	}
	files := []string{}
	for _, o := range r.Outputs {
		if fp := filePath(o.File); fp != "" && o.Error == "" {
			files = append(files, fp)
		}
	}
	if len(files) > 0 {
		v["file_path"] = files[len(files)-1]
		v["files"] = files
	}
	if r.Error != "" {
		v["error"] = r.Error
	}
	return v
}

func (h *Handler) mcpListCaptures(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		State string `json:"state"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	ctx, err := h.mcpCall(ctx, call, ActPcapRead, "")
	if err != nil {
		return nil, err
	}
	cs, err := h.d.Agent.ListCaptures(ctx)
	if err != nil {
		return nil, err
	}
	rs, err := h.d.Agent.ListRings(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(cs)+len(rs))
	for _, c := range cs {
		if a.State == "" || c.State == a.State {
			out = append(out, captureView(c))
		}
	}
	for _, r := range rs {
		if a.State == "" || r.State == a.State {
			out = append(out, ringView(r))
		}
	}
	return jsonResult(map[string]any{"captures": out}), nil
}

func (h *Handler) mcpStartCapture(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		Interface       string        `json:"interface"`
		Filter          string        `json:"filter"`
		DurationLimitMs time.Duration `json:"duration_limit_ms"`
		SizeLimitBytes  int64         `json:"size_limit_bytes"`
		Mode            string        `json:"mode"`
		PreTriggerMs    time.Duration `json:"pre_trigger_ms"`
		PostTriggerMs   time.Duration `json:"post_trigger_ms"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.Interface == "" || a.Interface == "auto" || !validSegment(a.Interface) {
		return nil, mcp.InvalidParams("interface is required (an interface name)")
	}
	if a.SizeLimitBytes < 0 {
		return nil, mcp.InvalidParams("size_limit_bytes must be positive")
	}
	switch a.Mode {
	case "", "live":
		if a.PreTriggerMs != 0 || a.PostTriggerMs != 0 {
			return nil, mcp.InvalidParams("pre_trigger_ms/post_trigger_ms apply to mode=ring only")
		}
		dur, err := msDur(a.DurationLimitMs, 0, mcpMaxCaptureTime, "duration_limit_ms")
		if err != nil {
			return nil, err
		}
		ctx, err = h.mcpCall(ctx, call, ActPcapWrite, a.Interface)
		if err != nil {
			return nil, err
		}
		c, err := h.d.Agent.StartCapture(ctx, agentclient.CaptureSpec{ID: newCaptureID("mcp", h.now()), Interface: a.Interface,
			Filter: a.Filter, Duration: contracts.Duration(dur), MaxBytes: a.SizeLimitBytes})
		if err != nil {
			return nil, err
		}
		return jsonResult(captureView(c)), nil
	case "ring":
		if a.DurationLimitMs != 0 || a.SizeLimitBytes != 0 {
			return nil, mcp.InvalidParams("duration_limit_ms/size_limit_bytes apply to mode=live only")
		}
		pre, err := msDur(a.PreTriggerMs, time.Minute, mcpMaxWindow, "pre_trigger_ms")
		if err != nil {
			return nil, err
		}
		post, err := msDur(a.PostTriggerMs, 0, mcpMaxWindow, "post_trigger_ms")
		if err != nil {
			return nil, err
		}
		ctx, err = h.mcpCall(ctx, call, ActPcapWrite, a.Interface)
		if err != nil {
			return nil, err
		}
		r, err := h.d.Agent.StartRing(ctx, agentclient.RingSpec{ID: newCaptureID("mcp-ring", h.now()), Interface: a.Interface,
			Filter: a.Filter, PreWindow: contracts.Duration(pre), PostWindow: contracts.Duration(post)})
		if err != nil {
			return nil, err
		}
		return jsonResult(ringView(r)), nil
	default:
		return nil, mcp.InvalidParams(`mode must be "live" or "ring"`)
	}
}

func captureID(raw json.RawMessage) (string, error) {
	var a struct {
		CaptureID string `json:"capture_id"`
	}
	if err := mcp.DecodeArgs(raw, &a); err != nil {
		return "", err
	}
	if !validSegment(a.CaptureID) {
		return "", mcp.InvalidParams("capture_id is required")
	}
	return a.CaptureID, nil
}

func (h *Handler) mcpStopCapture(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	id, err := captureID(call.Args)
	if err != nil {
		return nil, err
	}
	ctx, err = h.mcpCall(ctx, call, ActPcapWrite, id)
	if err != nil {
		return nil, err
	}
	c, err := h.d.Agent.StopCapture(ctx, id)
	if err == nil {
		return jsonResult(captureView(c)), nil
	}
	if !isCode(err, contracts.ErrNotFound) {
		return nil, err
	}
	r, err := h.d.Agent.StopRing(ctx, id)
	if err != nil {
		return nil, err
	}
	return jsonResult(ringView(r)), nil
}

func (h *Handler) mcpTriggerCapture(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	id, err := captureID(call.Args)
	if err != nil {
		return nil, err
	}
	ctx, err = h.mcpCall(ctx, call, ActPcapWrite, id)
	if err != nil {
		return nil, err
	}
	r, err := h.d.Agent.TriggerRing(ctx, id)
	if err != nil {
		return nil, err
	}
	return jsonResult(ringView(r)), nil
}

func (h *Handler) mcpConvert(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		SessionID string     `json:"session_id"`
		From      *time.Time `json:"from"`
		To        *time.Time `json:"to"`
		Converter string     `json:"converter"`
		Format    string     `json:"format"`
		Name      string     `json:"name"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if a.SessionID == "" {
		return nil, mcp.InvalidParams("session_id is required")
	}
	if err := authz.Allow(h.d.Authz, call.Principal, ActPcapConvert, a.SessionID); err != nil {
		return nil, err
	}
	res, err := h.Convert(ctx, call.Principal, ConversionRequest{
		Source:    ConversionSource{SessionID: a.SessionID, From: a.From, To: a.To},
		Converter: a.Converter, Format: a.Format, Name: a.Name,
	})
	if err != nil {
		return nil, err
	}
	return jsonResult(res), nil
}

// --- optional groups ----------------------------------------------------

// agentJSON performs one JSON call through the proxy path and decodes the
// response (nil out discards it).
func (h *Handler) agentJSON(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	hdr := http.Header{}
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return contracts.Errf(contracts.ErrInternal, err.Error())
		}
		rd = bytes.NewReader(b)
		hdr.Set("Content-Type", "application/json")
	}
	resp, err := h.d.Agent.Do(ctx, method, path, nil, hdr, rd)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return agentclient.ResponseError(resp)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out); err != nil {
		return contracts.Errf(contracts.ErrInternal, "decode agent response: "+err.Error())
	}
	return nil
}

func idArg(raw json.RawMessage, field string) (string, error) {
	m := map[string]string{}
	if err := mcp.DecodeArgs(raw, &m); err != nil {
		return "", err
	}
	if len(m) != 1 || !validSegment(m[field]) {
		return "", mcp.InvalidParams("%s is required", field)
	}
	return m[field], nil
}

func (h *Handler) serviceTools() []mcp.Tool {
	idSchema := func(f string) json.RawMessage {
		return schema(`{"type":"object","additionalProperties":false,"required":["` + f + `"],"properties":{"` + f + `":{"type":"string","minLength":1,"maxLength":64}}}`)
	}
	return []mcp.Tool{
		{
			Name: "list_network_services", Title: "List network services",
			Description: "List the host network services (DHCP/DNS, NAT, Wi-Fi AP, NTP, syslog) managed by csd.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{}}`),
			Annotations: annLocal,
			Handler: func(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
				if err := mcp.DecodeArgs(call.Args, &struct{}{}); err != nil {
					return nil, err
				}
				ctx, err := h.mcpCall(ctx, call, ActServicesRead, "")
				if err != nil {
					return nil, err
				}
				var out map[string]any
				if err := h.agentJSON(ctx, http.MethodGet, "/agent/v1/services", nil, &out); err != nil {
					return nil, err
				}
				return jsonResult(out), nil
			},
		},
		{
			Name: "start_dhcp_dns", Title: "Start DHCP/DNS server",
			Description: "Create or replace a dnsmasq DHCP/DNS instance on a service interface. DHCP on a management interface is refused by the host agent.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["spec"],"properties":{"spec":{"type":"object","description":"dnsmasq Spec {id, interface, dhcp, dns, persistent}"}}}`),
			Annotations: annDestr,
			Handler: func(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
				var a struct {
					Spec map[string]any `json:"spec"`
				}
				if err := mcp.DecodeArgs(call.Args, &a); err != nil {
					return nil, err
				}
				if a.Spec == nil {
					return nil, mcp.InvalidParams("spec is required")
				}
				id, _ := a.Spec["id"].(string)
				ctx, err := h.mcpCall(ctx, call, ActServicesWrite, id)
				if err != nil {
					return nil, err
				}
				var out map[string]any
				if err := h.agentJSON(ctx, http.MethodPost, "/agent/v1/services/dnsmasq", a.Spec, &out); err != nil {
					return nil, err
				}
				return jsonResult(out), nil
			},
		},
		h.deleteTool("stop_dhcp_dns", "Stop DHCP/DNS server", "Stop and remove a dnsmasq instance.", "id", "/agent/v1/services/dnsmasq/", idSchema("id")),
		h.deleteTool("stop_wifi_ap", "Stop Wi-Fi AP", "Stop and remove a Wi-Fi access point.", "id", "/agent/v1/services/wifiap/", idSchema("id")),
		{
			Name: "set_nat_rule", Title: "Set NAT rule",
			Description: "Create or replace (rule) or delete (delete_id) an explicit NAT/forwarding rule. NAT is never implicit.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{` +
				`"rule":{"type":"object","description":"Rule {id, from_interface?, from_subnet?, to, masquerade, persistent?}"},` +
				`"delete_id":{"type":"string","maxLength":64}}}`),
			Annotations: annDestr,
			Handler: func(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
				var a struct {
					Rule     map[string]any `json:"rule"`
					DeleteID string         `json:"delete_id"`
				}
				if err := mcp.DecodeArgs(call.Args, &a); err != nil {
					return nil, err
				}
				if (a.Rule == nil) == (a.DeleteID == "") {
					return nil, mcp.InvalidParams("give exactly one of rule or delete_id")
				}
				if a.DeleteID != "" {
					if !validSegment(a.DeleteID) {
						return nil, mcp.InvalidParams("invalid delete_id")
					}
					ctx, err := h.mcpCall(ctx, call, ActServicesWrite, a.DeleteID)
					if err != nil {
						return nil, err
					}
					if err := h.agentJSON(ctx, http.MethodDelete, "/agent/v1/services/nat/"+a.DeleteID, nil, nil); err != nil {
						return nil, err
					}
					return jsonResult(map[string]any{"deleted": a.DeleteID}), nil
				}
				id, _ := a.Rule["id"].(string)
				ctx, err := h.mcpCall(ctx, call, ActServicesWrite, id)
				if err != nil {
					return nil, err
				}
				var out map[string]any
				if err := h.agentJSON(ctx, http.MethodPost, "/agent/v1/services/nat", a.Rule, &out); err != nil {
					return nil, err
				}
				return jsonResult(out), nil
			},
		},
	}
}

func (h *Handler) deleteTool(name, title, desc, field, prefix string, in json.RawMessage) mcp.Tool {
	return mcp.Tool{
		Name: name, Title: title, Description: desc, InputSchema: in, Annotations: annDestr,
		Handler: func(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
			id, err := idArg(call.Args, field)
			if err != nil {
				return nil, err
			}
			ctx, err = h.mcpCall(ctx, call, ActServicesWrite, id)
			if err != nil {
				return nil, err
			}
			if err := h.agentJSON(ctx, http.MethodDelete, prefix+id, nil, nil); err != nil {
				return nil, err
			}
			return jsonResult(map[string]any{"deleted": id}), nil
		},
	}
}

func (h *Handler) configTools() []mcp.Tool {
	return []mcp.Tool{
		{
			Name: "configure_interface", Title: "Configure interface",
			Description: "Set static addresses, enable the DHCP client, or set link up/down on an interface. Changes to a management interface " +
				"come back pending (transaction with deadline) and are reverted automatically unless a human or confirm_network_change confirms them " +
				"before the deadline; this tool never confirms.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["interface","mode"],"properties":{` +
				`"interface":{"type":"string","minLength":1,"maxLength":15},` +
				`"mode":{"type":"string","enum":["static","dhcp","link"]},` +
				`"addresses":{"type":"array","maxItems":16,"items":{"type":"string"},"description":"CIDRs for mode=static"},` +
				`"gateway":{"type":"string"},"up":{"type":"boolean","description":"Link state for mode=link"},` +
				`"revert_after_ms":{"type":"integer","minimum":10000,"maximum":600000}}}`),
			Annotations: annDestr, Handler: h.mcpConfigure,
		},
		{
			Name: "confirm_network_change", Title: "Confirm or revert network change",
			Description: "Confirm (keep) or revert a pending network transaction returned by configure_interface.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["transaction_id","action"],"properties":{` +
				`"transaction_id":{"type":"string","minLength":1,"maxLength":64},"action":{"type":"string","enum":["confirm","revert"]}}}`),
			Annotations: annDestr, Handler: h.mcpConfirm,
		},
	}
}

func (h *Handler) mcpConfigure(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		Interface     string        `json:"interface"`
		Mode          string        `json:"mode"`
		Addresses     []string      `json:"addresses"`
		Gateway       string        `json:"gateway"`
		Up            *bool         `json:"up"`
		RevertAfterMs time.Duration `json:"revert_after_ms"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if !validSegment(a.Interface) {
		return nil, mcp.InvalidParams("interface is required")
	}
	body := map[string]any{}
	if a.RevertAfterMs != 0 {
		if a.RevertAfterMs < 10000 || a.RevertAfterMs > 600000 {
			return nil, mcp.InvalidParams("revert_after_ms must be 10000..600000")
		}
		body["revert_after"] = contracts.Duration(a.RevertAfterMs * time.Millisecond)
	}
	base := "/agent/v1/network/interfaces/" + a.Interface
	var method, path string
	switch a.Mode {
	case "static":
		if len(a.Addresses) == 0 || len(a.Addresses) > 16 {
			return nil, mcp.InvalidParams("addresses: 1..16 CIDRs required for mode=static")
		}
		body["addrs"] = a.Addresses
		if a.Gateway != "" {
			body["gateway"] = a.Gateway
		}
		method, path = http.MethodPut, base+"/static"
	case "dhcp":
		method, path = http.MethodPost, base+"/dhcp"
	case "link":
		if a.Up == nil {
			return nil, mcp.InvalidParams("up is required for mode=link")
		}
		body["up"] = *a.Up
		method, path = http.MethodPut, base+"/link"
	default:
		return nil, mcp.InvalidParams(`mode must be "static", "dhcp" or "link"`)
	}
	ctx, err := h.mcpCall(ctx, call, ActNetworkWrite, a.Interface)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := h.agentJSON(ctx, method, path, body, &out); err != nil {
		return nil, err
	}
	// The ChangeResult is returned as-is: a pending management transaction
	// is surfaced, never confirmed here.
	return jsonResult(out), nil
}

func (h *Handler) mcpConfirm(ctx context.Context, call mcp.Call) (*mcp.Result, error) {
	var a struct {
		TransactionID string `json:"transaction_id"`
		Action        string `json:"action"`
	}
	if err := mcp.DecodeArgs(call.Args, &a); err != nil {
		return nil, err
	}
	if !validSegment(a.TransactionID) {
		return nil, mcp.InvalidParams("transaction_id is required")
	}
	if a.Action != "confirm" && a.Action != "revert" {
		return nil, mcp.InvalidParams(`action must be "confirm" or "revert"`)
	}
	ctx, err := h.mcpCall(ctx, call, ActNetworkWrite, a.TransactionID)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := h.agentJSON(ctx, http.MethodPost, "/agent/v1/network/transactions/"+a.TransactionID+"/"+a.Action, nil, &out); err != nil {
		return nil, err
	}
	return jsonResult(out), nil
}
