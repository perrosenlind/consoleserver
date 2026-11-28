package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// fakeCaller returns canned JSON per function and records calls.
type fakeCaller struct {
	results map[string]string
	errs    map[string]error
	calls   []string
	inputs  []map[string]any
	opts    []CallOptions
}

func (f *fakeCaller) Call(_ context.Context, fn string, in, out any, o CallOptions) error {
	f.calls = append(f.calls, fn)
	f.opts = append(f.opts, o)
	b, _ := json.Marshal(in)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	f.inputs = append(f.inputs, m)
	if err := f.errs[fn]; err != nil {
		return err
	}
	if r, ok := f.results[fn]; ok && out != nil {
		return json.Unmarshal([]byte(r), out)
	}
	return nil
}

func TestFingerprinterAdapter(t *testing.T) {
	fc := &fakeCaller{results: map[string]string{"fingerprint": `{"matched":true,"confidence":0.5,"vendor":"v"}`}}
	f := NewFingerprinter("p", fc)
	r, err := f.Fingerprint(context.Background(), "s1", strings.Repeat("x", MaxFingerprintText+10))
	if err != nil || r.Vendor != "v" {
		t.Fatal(r, err)
	}
	if len(fc.inputs[0]["text"].(string)) != MaxFingerprintText || fc.opts[0].Sessions[0] != "s1" {
		t.Fatal("text not truncated / session not bound")
	}
	fc.results["fingerprint"] = `{"matched":true,"confidence":2}`
	if _, err := f.Fingerprint(context.Background(), "", "x"); !errors.Is(err, ErrABI) {
		t.Fatal(err)
	}
	if len(fc.opts[1].Sessions) != 0 {
		t.Fatal("empty session bound")
	}
}

func TestConsoleToPCAPAdapterChunking(t *testing.T) {
	fc := &fakeCaller{results: map[string]string{
		"pcap_begin": `{"link_type":0}`,
		"pcap_chunk": `{"packets":[{"ts_ns":1000000000,"data":"AAE=","orig_len":0}]}`,
		"pcap_end":   `{"packets":[{"ts_ns":5,"data":"AQ==","orig_len":64}]}`,
	}}
	c := NewConsoleToPCAP("p", fc)
	c.ChunkSize = 16
	in := "line one\nline two\n" + strings.Repeat("L", 10000) + "\nlast" // a long line
	var pkts []Packet
	lt, err := c.Convert(context.Background(), strings.NewReader(in), func(p Packet) error { pkts = append(pkts, p); return nil })
	if err != nil || lt != 1 {
		t.Fatal(lt, err)
	}
	chunks := 0
	total := 0
	for i, fn := range fc.calls {
		if fn == "pcap_chunk" {
			chunks++
			s := fc.inputs[i]["text"].(string)
			total += len(s)
		}
	}
	if fc.calls[0] != "pcap_begin" || fc.calls[len(fc.calls)-1] != "pcap_end" || chunks < 3 || total != len(in) {
		t.Fatalf("calls %v chunks %d total %d/%d", fc.calls, chunks, total, len(in))
	}
	if len(pkts) != chunks+1 || pkts[0].OrigLen != 2 || pkts[0].TS.Unix() != 1 || pkts[len(pkts)-1].OrigLen != 64 {
		t.Fatalf("%+v", pkts[len(pkts)-1])
	}
}

func TestConsoleToPCAPAdapterErrors(t *testing.T) {
	boom := errors.New("boom")
	for _, fn := range []string{"pcap_begin", "pcap_chunk", "pcap_end"} {
		fc := &fakeCaller{results: map[string]string{}, errs: map[string]error{fn: boom}}
		c := NewConsoleToPCAP("p", fc)
		if _, err := c.Convert(context.Background(), strings.NewReader("a\nb\n"), func(Packet) error { return nil }); !errors.Is(err, boom) {
			t.Errorf("%s: %v", fn, err)
		}
	}
	fc := &fakeCaller{results: map[string]string{"pcap_chunk": `{"packets":[{"data":"AA=="},{"data":"AA=="}]}`}}
	c := NewConsoleToPCAP("p", fc)
	c.MaxPackets = 1
	if _, err := c.Convert(context.Background(), strings.NewReader("a\n"), func(Packet) error { return nil }); err == nil {
		t.Fatal("max packets")
	}
	c.MaxPackets = 10
	if _, err := c.Convert(context.Background(), strings.NewReader("a\n"), func(Packet) error { return boom }); !errors.Is(err, boom) {
		t.Fatal("emit error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.ChunkSize = 0
	if _, err := c.Convert(ctx, strings.NewReader("a\nb\n"), func(Packet) error { return nil }); !errors.Is(err, context.Canceled) {
		t.Fatal("ctx", err)
	}
	if _, err := c.Convert(context.Background(), errReader{}, func(Packet) error { return nil }); err == nil {
		t.Fatal("read error")
	}
	// flush errors on size boundary (both normal and long-line paths)
	fc2 := &fakeCaller{results: map[string]string{}, errs: map[string]error{}}
	c2 := NewConsoleToPCAP("p", fc2)
	c2.ChunkSize = 4
	fc2.errs["pcap_chunk"] = boom
	if _, err := c2.Convert(context.Background(), strings.NewReader("abc\ndef\n"), func(Packet) error { return nil }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, err := c2.Convert(context.Background(), strings.NewReader("ab\n"+strings.Repeat("x", 9000)), func(Packet) error { return nil }); !errors.Is(err, boom) {
		t.Fatal(err)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestEventParserAdapter(t *testing.T) {
	fc := &fakeCaller{results: map[string]string{"parse_events": `{"events":[{"type":"link_down","severity":"bogus","message":"m","line":3,"data":{"port":"1"}}]}`}}
	p := NewEventParser("p", fc)
	evs, err := p.Parse(context.Background(), "s1", []string{"a"})
	if err != nil || len(evs) != 1 {
		t.Fatal(evs, err)
	}
	e := evs[0]
	if e.Type != "plugin.p.link_down" || e.Severity != "info" || e.Data["line"] != 3 || e.Data["port"] != "1" || e.SessionID != "s1" || e.Source != contracts.SourcePlugin {
		t.Fatalf("%+v", e)
	}
	if _, err := p.Parse(context.Background(), "", make([]string, MaxParseLines+1)); err == nil {
		t.Fatal("too many lines")
	}
	fc.results["parse_events"] = `{"events":[{"type":"Bad!"}]}`
	if _, err := p.Parse(context.Background(), "", []string{"a"}); !errors.Is(err, ErrABI) {
		t.Fatal(err)
	}
	many := make([]string, 0, 40)
	for i := 0; i < 20; i++ {
		many = append(many, `{"type":"x"}`)
	}
	fc.results["parse_events"] = `{"events":[` + strings.Join(many, ",") + `]}`
	if _, err := p.Parse(context.Background(), "", []string{"a"}); !errors.Is(err, ErrABI) {
		t.Fatal("event flood", err)
	}
	fc.errs = map[string]error{"parse_events": errors.New("x")}
	if _, err := p.Parse(context.Background(), "", nil); err == nil {
		t.Fatal("err")
	}
}

func TestWorkflowStepAdapter(t *testing.T) {
	fc := &fakeCaller{results: map[string]string{
		"workflow_steps": `{"steps":[{"name":"say_hello"}]}`,
		"workflow_run":   `{"output":{"ok":true}}`,
	}}
	w := NewWorkflowStep("p", fc)
	steps, err := w.Steps(context.Background())
	if err != nil || steps[0].Name != "plugin:p:say_hello" {
		t.Fatal(steps, err)
	}
	out, err := w.Run(context.Background(), "plugin:p:say_hello", "s1", map[string]any{"a": 1})
	if err != nil || out["ok"] != true || fc.inputs[1]["step"] != "say_hello" {
		t.Fatal(out, err)
	}
	if _, err := w.Run(context.Background(), "Bad Name", "", nil); err == nil {
		t.Fatal("bad name")
	}
	fc.results["workflow_steps"] = `{"steps":[{"name":"Bad"}]}`
	if _, err := w.Steps(context.Background()); !errors.Is(err, ErrABI) {
		t.Fatal(err)
	}
	var many []string
	for i := 0; i < 65; i++ {
		many = append(many, fmt.Sprintf(`{"name":"s%d"}`, i))
	}
	fc.results["workflow_steps"] = `{"steps":[` + strings.Join(many, ",") + `]}`
	if _, err := w.Steps(context.Background()); !errors.Is(err, ErrABI) {
		t.Fatal(err)
	}
	fc.errs = map[string]error{"workflow_steps": errors.New("x")}
	if _, err := w.Steps(context.Background()); err == nil {
		t.Fatal("err")
	}
}

func TestRiskRulesAdapter(t *testing.T) {
	fc := &fakeCaller{results: map[string]string{}}
	p := NewRiskRulesProvider("p", fc)
	fc.results["risk_rules"] = `{"rules":[{"id":"erase","name":"n","pattern":"^erase","action":"block","maintenance_window":"x"},{"id":"r2","pattern":"x","action":"approval","scope":"vendor:cisco"}]}`
	rules, err := p.Rules(context.Background())
	if err != nil || len(rules) != 2 || rules[0].ID != "plugin:p:erase" || rules[0].Scope != "global" || !rules[0].Enabled || rules[0].MaintenanceWindow != "" {
		t.Fatalf("%+v %v", rules, err)
	}
	bad := []string{
		`{"rules":[{"id":"a","pattern":"x","action":"allow"}]}`,
		`{"rules":[{"id":"","pattern":"x","action":"block"}]}`,
		`{"rules":[{"id":"a","pattern":"(","action":"block"}]}`,
		`{"rules":[{"id":"a","pattern":"","action":"block"}]}`,
		`{"rules":[{"id":"a","pattern":"x","action":"block","scope":"everything"}]}`,
	}
	for _, b := range bad {
		fc.results["risk_rules"] = b
		if _, err := p.Rules(context.Background()); !errors.Is(err, ErrABI) {
			t.Errorf("%s: %v", b, err)
		}
	}
	var many []string
	for i := 0; i < 257; i++ {
		many = append(many, fmt.Sprintf(`{"id":"r%d","pattern":"x","action":"block"}`, i))
	}
	fc.results["risk_rules"] = `{"rules":[` + strings.Join(many, ",") + `]}`
	if _, err := p.Rules(context.Background()); !errors.Is(err, ErrABI) {
		t.Fatal(err)
	}
	fc.errs = map[string]error{"risk_rules": errors.New("x")}
	if _, err := p.Rules(context.Background()); err == nil {
		t.Fatal("err")
	}
}

func TestMCPToolsAdapter(t *testing.T) {
	fc := &fakeCaller{results: map[string]string{
		"mcp_tools": `{"tools":[{"name":"shout","description":"d"}]}`,
		"mcp_call":  `{"text":"HI"}`,
	}}
	p := NewMCPToolsProvider("com.example.x-1", fc)
	if p.ToolPrefix() != "plugin_com_example_x_1__" {
		t.Fatal(p.ToolPrefix())
	}
	tools, err := p.Tools(context.Background())
	if err != nil || tools[0].Name != "plugin_com_example_x_1__shout" {
		t.Fatal(tools, err)
	}
	res, err := p.CallTool(context.Background(), tools[0].Name, nil, "s1")
	if err != nil || res.Text != "HI" || fc.inputs[1]["name"] != "shout" {
		t.Fatal(res, err)
	}
	if _, err := p.CallTool(context.Background(), "plugin_other__x", nil, ""); err == nil {
		t.Fatal("foreign tool accepted")
	}
	fc.results["mcp_tools"] = `{"tools":[{"name":"Bad Name"}]}`
	if _, err := p.Tools(context.Background()); !errors.Is(err, ErrABI) {
		t.Fatal(err)
	}
	var many []string
	for i := 0; i < 65; i++ {
		many = append(many, fmt.Sprintf(`{"name":"t%d"}`, i))
	}
	fc.results["mcp_tools"] = `{"tools":[` + strings.Join(many, ",") + `]}`
	if _, err := p.Tools(context.Background()); !errors.Is(err, ErrABI) {
		t.Fatal(err)
	}
	fc.errs = map[string]error{"mcp_tools": errors.New("x")}
	if _, err := p.Tools(context.Background()); err == nil {
		t.Fatal("err")
	}
}

// End-to-end: every adapter against the kitchensink guest.
func TestAdaptersWithGuest(t *testing.T) {
	needGuests(t)
	env := newTestEnv(t, EngineConfig{})
	m := testManifest("ks.adapters", EPFingerprinter, EPConsoleToPCAP, EPEventParser, EPWorkflowStep, EPRiskRules, EPMCPTools)
	m.Capabilities.MCPExpose = true
	l := env.load(t, ksWasm, m, Capabilities{SerialWrite: true, MCPExpose: true})
	ctx := context.Background()

	r, err := NewFingerprinter(m.ID, l).Fingerprint(ctx, "", "KS banner")
	if err != nil || !r.Matched || r.Vendor != "ks" {
		t.Fatal(r, err)
	}
	if _, err := NewFingerprinter(m.ID, l).Fingerprint(ctx, "", "BADCONF"); !errors.Is(err, ErrABI) {
		t.Fatal(err)
	}

	pin, err := l.Pin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conv := NewConsoleToPCAP(m.ID, pin)
	conv.ChunkSize = 32
	var pkts []Packet
	text := "noise\nPKT 0001020304\nmore noise\nPKT ffee\nPKT 00\n"
	lt, err := conv.Convert(ctx, strings.NewReader(text), func(p Packet) error { pkts = append(pkts, p); return nil })
	pin.Close()
	if err != nil || lt != 1 || len(pkts) != 4 || pkts[1].Data[0] != 0xff || pkts[3].Data[0] != 3 || pkts[3].OrigLen != 60 {
		t.Fatalf("lt=%d err=%v pkts=%+v", lt, err, pkts)
	}
	if err := pin.Call(ctx, "echo", nil, nil, CallOptions{}); !errors.Is(err, ErrClosed) {
		t.Fatal("pinned after close", err)
	}
	pin.Close() // idempotent

	evs, err := NewEventParser(m.ID, l).Parse(ctx, "s1", []string{"ok", "port1 LINK DOWN"})
	if err != nil || len(evs) != 1 || evs[0].Type != "plugin.ks.adapters.link_down" || evs[0].Data["line"] != 2 {
		t.Fatalf("%+v %v", evs, err)
	}
	ws := NewWorkflowStep(m.ID, l)
	steps, err := ws.Steps(ctx)
	if err != nil || len(steps) != 1 {
		t.Fatal(steps, err)
	}
	out, err := ws.Run(ctx, steps[0].Name, "s9", nil)
	if err != nil || out["sent"] != true {
		t.Fatal(out, err)
	}
	if sent := env.serial.Sent(); len(sent) != 1 || sent[0].Session != "s9" || sent[0].Data != "hello\n" {
		t.Fatalf("%+v", sent)
	}
	rules, err := NewRiskRulesProvider(m.ID, l).Rules(ctx)
	if err != nil || rules[0].ID != "plugin:ks.adapters:erase" {
		t.Fatal(rules, err)
	}
	mp := NewMCPToolsProvider(m.ID, l)
	tools, err := mp.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatal(tools, err)
	}
	res, err := mp.CallTool(ctx, tools[0].Name, json.RawMessage(`{"text":"hi"}`), "")
	if err != nil || res.Text != "HI" {
		t.Fatal(res, err)
	}
}

func TestPinnedTrapMarksUnhealthy(t *testing.T) {
	env := newTestEnv(t, EngineConfig{})
	l := env.load(t, abiModule(nil, cat(opUnreachable, i64c(0)), nil), testManifest("pin.trap"), Capabilities{})
	p, err := l.Pin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Call(context.Background(), "f", nil, nil, CallOptions{}); !errors.Is(err, ErrTrap) {
		t.Fatal(err)
	}
	if err := p.Call(context.Background(), "f", nil, nil, CallOptions{}); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	p.Close()
	if l.Stats().IdleInstances != 0 {
		t.Fatal("unhealthy instance returned to pool")
	}
	if err := p.Call(context.Background(), "", nil, nil, CallOptions{}); err == nil {
		t.Fatal("closed")
	}
	_ = l.Close(context.Background())
	if _, err := l.Pin(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
}
