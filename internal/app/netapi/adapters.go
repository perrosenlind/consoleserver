package netapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/configmgmt"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/trigger"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ToolRunner runs agent network tools for other app services. It
// implements workflow.ToolRunner and configmgmt.ToolRunner.
type ToolRunner struct{ c *agentclient.Client }

var (
	_ workflow.ToolRunner   = (*ToolRunner)(nil)
	_ configmgmt.ToolRunner = (*ToolRunner)(nil)
	_ trigger.PcapStarter   = (*PcapStarter)(nil)
)

// NewToolRunner returns a ToolRunner on top of c.
func NewToolRunner(c *agentclient.Client) *ToolRunner { return &ToolRunner{c: c} }

// agent per-reply/per-probe bounds (netsvc API.md).
const (
	maxPerReply   = 10 * time.Second
	defPerReply   = 2 * time.Second
	maxAgentPings = 100
)

func autoIface(s string) string {
	if s == "auto" {
		return ""
	}
	return s
}

// argInt reads an integer argument (JSON numbers decode as float64).
func argInt(args map[string]any, key string, def int) (int, error) {
	v, ok := args[key]
	if !ok || v == nil {
		return def, nil
	}
	switch n := v.(type) {
	case float64:
		if n != float64(int(n)) {
			return 0, fmt.Errorf("%s must be an integer", key)
		}
		return int(n), nil
	case int:
		return n, nil
	case int64:
		return int(n), nil
	case json.Number:
		i, err := strconv.Atoi(n.String())
		if err != nil {
			return 0, fmt.Errorf("%s must be an integer", key)
		}
		return i, nil
	case string:
		i, err := strconv.Atoi(n)
		if err != nil {
			return 0, fmt.Errorf("%s must be an integer", key)
		}
		return i, nil
	}
	return 0, fmt.Errorf("%s must be an integer", key)
}

func argString(args map[string]any, key string) string {
	s, _ := args[key].(string)
	return s
}

func argBool(args map[string]any, key string) bool {
	b, _ := args[key].(bool)
	return b
}

func toMap(v any) map[string]any {
	b, _ := json.Marshal(v)
	m := map[string]any{}
	_ = json.Unmarshal(b, &m)
	return m
}

// RunTool implements workflow.ToolRunner. Tools: ping, traceroute, dns,
// port_check (aliases tcp_test, tcp-test). Interface "auto" or empty uses
// the kernel route lookup. Success: ping ≥1 reply, traceroute reached,
// dns rcode NOERROR, port_check open.
func (t *ToolRunner) RunTool(ctx context.Context, req workflow.ToolRequest) (workflow.ToolResult, error) {
	if t == nil || t.c == nil {
		return workflow.ToolResult{}, errNotConfigured
	}
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}
	p := req.Principal
	ctx = agentclient.WithCall(ctx, agentclient.CallContext{Principal: &p})
	args := req.Args
	if args == nil {
		args = map[string]any{}
	}
	iface := autoIface(req.Interface)
	inv := func(err error) error { return contracts.Errf(contracts.ErrInvalid, err.Error()) }
	switch req.Tool {
	case "ping":
		count, err := argInt(args, "count", 4)
		if err != nil {
			return workflow.ToolResult{}, inv(err)
		}
		size, err := argInt(args, "size", 0)
		if err != nil {
			return workflow.ToolResult{}, inv(err)
		}
		per := defPerReply
		if req.Timeout > 0 && req.Timeout < per {
			per = req.Timeout
		}
		r, err := t.c.Ping(ctx, agentclient.PingRequest{Host: req.Target, Iface: iface, Count: count, Size: size,
			Timeout: contracts.Duration(per), IPv6: argBool(args, "ipv6")})
		if err != nil {
			return workflow.ToolResult{}, err
		}
		s := r.Summary
		return workflow.ToolResult{Success: s.Received > 0, Data: toMap(s),
			Output: fmt.Sprintf("ping %s (%s): %d sent, %d received, %.0f%% loss, rtt min/avg/max %.2f/%.2f/%.2f ms",
				s.Host, s.Addr, s.Sent, s.Received, s.LossPct, s.MinMs, s.AvgMs, s.MaxMs)}, nil
	case "traceroute":
		hops, err := argInt(args, "max_hops", 0)
		if err != nil {
			return workflow.ToolResult{}, inv(err)
		}
		r, err := t.c.Traceroute(ctx, agentclient.TracerouteRequest{Host: req.Target, Iface: iface, MaxHops: hops, IPv6: argBool(args, "ipv6")})
		if err != nil {
			return workflow.ToolResult{}, err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "traceroute %s: %d hops, reached=%v", r.Summary.Host, r.Summary.Hops, r.Summary.Reached)
		for _, h := range r.Events {
			fmt.Fprintf(&b, "\n%2d %s", h.TTL, hopText(h))
		}
		d := toMap(r.Summary)
		d["hops_detail"] = r.Events
		return workflow.ToolResult{Success: r.Summary.Reached, Output: b.String(), Data: d}, nil
	case "dns":
		name := req.Target
		if n := argString(args, "name"); n != "" {
			name = n
		}
		r, err := t.c.DNSLookup(ctx, agentclient.DNSRequest{Name: name, Type: argString(args, "type"), Server: argString(args, "server"),
			Transport: argString(args, "transport"), Iface: iface})
		if err != nil {
			return workflow.ToolResult{}, err
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%s %s @%s: %s", r.Summary.Name, r.Summary.QType, r.Summary.Server, r.Summary.Rcode)
		for _, rr := range r.Summary.Records {
			fmt.Fprintf(&b, "\n%s %d %s %s", rr.Name, rr.TTL, rr.RRType, rr.Data)
		}
		return workflow.ToolResult{Success: r.Summary.Rcode == "NOERROR", Output: b.String(), Data: toMap(r.Summary)}, nil
	case "port_check", "tcp_test", "tcp-test":
		host := req.Target
		port, err := argInt(args, "port", 0)
		if err != nil {
			return workflow.ToolResult{}, inv(err)
		}
		if port == 0 {
			h, ps, err := net.SplitHostPort(req.Target)
			if err != nil {
				return workflow.ToolResult{}, contracts.Errf(contracts.ErrInvalid, "port_check needs args.port or target host:port")
			}
			host = h
			if port, err = strconv.Atoi(ps); err != nil {
				return workflow.ToolResult{}, contracts.Errf(contracts.ErrInvalid, "invalid port in target")
			}
		}
		var to time.Duration
		if req.Timeout > 0 {
			to = min(req.Timeout, 30*time.Second)
		}
		r, err := t.c.TCPTest(ctx, agentclient.TCPTestRequest{Host: host, Port: port, Iface: iface, Timeout: contracts.Duration(to)})
		if err != nil {
			return workflow.ToolResult{}, err
		}
		out := fmt.Sprintf("tcp %s:%d: %s", r.Host, r.Port, r.Result)
		if r.Error != "" {
			out += " (" + r.Error + ")"
		}
		return workflow.ToolResult{Success: r.Open, Output: out, Data: toMap(r)}, nil
	default:
		return workflow.ToolResult{}, contracts.Errf(contracts.ErrInvalid, "unknown network tool "+strconv.Quote(req.Tool)+" (ping, traceroute, dns, port_check)")
	}
}

func hopText(h agentclient.Hop) string {
	switch {
	case h.Timeout:
		return "*"
	case h.Note != "":
		return fmt.Sprintf("%s %.2f ms %s", h.Addr, h.RTTMs, h.Note)
	default:
		return fmt.Sprintf("%s %.2f ms", h.Addr, h.RTTMs)
	}
}

// Ping implements configmgmt.ToolRunner. timeout is the whole check's
// budget; the per-reply timeout is capped at 2s and count at 100.
func (t *ToolRunner) Ping(ctx context.Context, target string, count int, timeout time.Duration) (configmgmt.PingResult, error) {
	if t == nil || t.c == nil {
		return configmgmt.PingResult{}, errNotConfigured
	}
	count = min(max(count, 1), maxAgentPings)
	per := defPerReply
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
		per = min(per, timeout)
	}
	r, err := t.c.Ping(ctx, agentclient.PingRequest{Host: target, Count: count, Timeout: contracts.Duration(per)})
	if err != nil {
		return configmgmt.PingResult{}, err
	}
	return configmgmt.PingResult{Sent: r.Summary.Sent, Received: r.Summary.Received,
		RTT: time.Duration(r.Summary.AvgMs * float64(time.Millisecond))}, nil
}

// PcapStarter implements trigger.PcapStarter on the agent's capture API.
//
// A pre-trigger window only exists when a ring is already capturing, so
// StartPcap triggers an armed ring on the requested interface (and filter,
// when given) if there is one; the ring's own pre/post windows apply.
// Otherwise it starts a foreground capture of req.Post (default 5m) bounded
// by req.MaxBytes; the pre-trigger window is then lost and logged.
type PcapStarter struct {
	c   *agentclient.Client
	log *slog.Logger
	now func() time.Time
}

// NewPcapStarter returns a PcapStarter on top of c.
func NewPcapStarter(c *agentclient.Client, log *slog.Logger) *PcapStarter {
	if log == nil {
		log = slog.Default()
	}
	return &PcapStarter{c: c, log: log, now: time.Now}
}

var idCleanRe = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// newCaptureID returns an agent-valid id (^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$).
func newCaptureID(prefix string, now time.Time) string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	prefix = strings.Trim(idCleanRe.ReplaceAllString(prefix, "-"), "-_")
	if len(prefix) > 32 {
		prefix = prefix[:32]
	}
	if prefix == "" {
		prefix = "cap"
	}
	return prefix + "-" + now.UTC().Format("20060102T150405") + "-" + hex.EncodeToString(b[:])
}

// StartPcap implements trigger.PcapStarter.
func (s *PcapStarter) StartPcap(ctx context.Context, req trigger.PcapRequest) (string, error) {
	if s == nil || s.c == nil {
		return "", errNotConfigured
	}
	if req.Interface == "" {
		return "", restx.InvalidField("interface", "required")
	}
	p := req.Principal
	ctx = agentclient.WithCall(ctx, agentclient.CallContext{Principal: &p})
	rings, err := s.c.ListRings(ctx)
	if err != nil {
		return "", err
	}
	for _, r := range rings {
		if r.State != "armed" || r.Spec.Interface != req.Interface || (req.Filter != "" && r.Spec.Filter != req.Filter) {
			continue
		}
		if _, err := s.c.TriggerRing(ctx, r.Spec.ID); err == nil {
			return r.Spec.ID, nil
		} else if !isCode(err, contracts.ErrConflict) && !isCode(err, contracts.ErrNotFound) {
			return "", err
		}
	}
	post := req.Post
	if post <= 0 {
		post = 5 * time.Minute
	}
	if req.Pre > 0 {
		s.log.Warn("no armed pre-trigger ring on interface; capturing post-trigger window only",
			"interface", req.Interface, "trigger_id", req.TriggerID, "pre", req.Pre)
	}
	prefix := "trg"
	if req.TriggerID != "" {
		prefix = "trg-" + req.TriggerID
	}
	id := newCaptureID(prefix, s.now())
	c, err := s.c.StartCapture(ctx, agentclient.CaptureSpec{ID: id, Interface: req.Interface,
		Filter: req.Filter, Duration: contracts.Duration(post), MaxBytes: req.MaxBytes})
	if err != nil {
		return "", err
	}
	if c.Spec.ID != "" {
		id = c.Spec.ID
	}
	return id, nil
}
