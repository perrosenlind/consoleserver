package vendorapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/configmgmt"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const iosOutput = "SW-LAB-A#show version\r\n" +
	"Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8, RELEASE SOFTWARE (fc1)\r\n" +
	"Technical Support: http://www.cisco.com/techsupport\r\n" +
	"Copyright (c) 1986-2023 by Cisco Systems, Inc.\r\n" +
	"cisco WS-C2960X-48FPD-L (APM86XXX) processor (revision B0) with 524288K bytes of memory.\r\n" +
	"Processor board ID FT000001\r\n" +
	"Model number                    : WS-C2960X-48FPD-L\r\n" +
	"System serial number            : FT000001\r\n" +
	"SW-LAB-A#"

var (
	storeOnce sync.Once
	vstore    *vendor.Store
)

func vendors(t *testing.T) *vendor.Store {
	t.Helper()
	storeOnce.Do(func() {
		var err error
		vstore, err = vendor.NewStore(vendor.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
		if err != nil {
			panic(err)
		}
	})
	return vstore
}

type fakeDevices struct {
	mu      sync.Mutex
	devs    map[string]contracts.Device
	saved   []string
	profile string
	saveErr error
}

func (f *fakeDevices) GetDevice(_ context.Context, id string) (contracts.Device, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.devs[id]
	if !ok {
		return d, contracts.Errf(contracts.ErrNotFound, "device "+id+" not found")
	}
	return d, nil
}

func (f *fakeDevices) SaveInventory(_ context.Context, id string, inv contracts.DeviceInventory, profile string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.saveErr != nil {
		return f.saveErr
	}
	d := f.devs[id]
	d.Inventory = inv
	f.devs[id] = d
	f.saved = append(f.saved, id)
	f.profile = profile
	return nil
}

type fakeOutput struct {
	data map[string]string
	err  error
}

func (o fakeOutput) RecentOutput(_ context.Context, sid string, max int) ([]byte, error) {
	if o.err != nil {
		return nil, o.err
	}
	return []byte(o.data[sid]), nil
}

type fakeSub struct{ ch chan contracts.Frame }

func (s *fakeSub) Frames() <-chan contracts.Frame { return s.ch }
func (s *fakeSub) Close() error                   { return nil }

// fakeBroker answers each probe with canned RX.
type fakeBroker struct {
	contracts.Broker
	mu        sync.Mutex
	sent      []contracts.TXRequest
	sub       *fakeSub
	reply     string
	attachErr error
	sendErr   error
}

func (b *fakeBroker) Attach(_ context.Context, id string, p contracts.Principal, from uint64, interactive bool) (contracts.Subscription, error) {
	if b.attachErr != nil {
		return nil, b.attachErr
	}
	b.sub = &fakeSub{ch: make(chan contracts.Frame, 16)}
	return b.sub, nil
}

func (b *fakeBroker) Send(_ context.Context, id string, req contracts.TXRequest) error {
	if b.sendErr != nil {
		return b.sendErr
	}
	b.mu.Lock()
	b.sent = append(b.sent, req)
	b.mu.Unlock()
	b.sub.ch <- contracts.Frame{Dir: contracts.DirTX, Data: req.Data}
	b.sub.ch <- contracts.Frame{Dir: contracts.DirRX, Data: []byte(b.reply)}
	return nil
}

type env struct {
	t   *testing.T
	s   *Service
	srv *httptest.Server
	dev *fakeDevices
	br  *fakeBroker
}

func newEnv(t *testing.T, mut ...func(*Deps)) *env {
	t.Helper()
	e := &env{t: t, br: &fakeBroker{reply: iosOutput}, dev: &fakeDevices{devs: map[string]contracts.Device{
		"d1": {ID: "d1", Name: "SW-LAB-A"},
		"d2": {ID: "d2", Name: "locked", Inventory: contracts.DeviceInventory{
			Vendor:   contracts.InventoryField{Value: "cisco", Source: "fingerprint"},
			Hostname: contracts.InventoryField{Value: "mine", Locked: true},
			Serial:   contracts.InventoryField{Value: "FT999999", Source: "manual"},
		}},
		"d3": {ID: "d3", Inventory: contracts.DeviceInventory{Vendor: contracts.InventoryField{Value: "junos"}}},
	}}}
	d := Deps{
		Vendors: vendors(t), Devices: e.dev, Broker: e.br,
		Output: fakeOutput{data: map[string]string{"s1": iosOutput, "s2": "nothing here"}},
		DeviceSession: func(_ context.Context, id string) (string, error) {
			return map[string]string{"d1": "s1", "d2": "s1", "d3": "s2"}[id], nil
		},
		SessionDevice: func(_ context.Context, sid string) (string, error) {
			if sid == "boom" {
				return "", errors.New("boom")
			}
			return map[string]string{"s1": "d1", "s2": "d3"}[sid], nil
		},
		ProbeWait: 50 * time.Millisecond, ProfileAliases: true,
	}
	for _, m := range mut {
		m(&d)
	}
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	e.s = s
	mux := http.NewServeMux()
	s.Register(mux)
	e.srv = httptest.NewServer(authz.Middleware(mux))
	t.Cleanup(e.srv.Close)
	return e
}

func (e *env) do(method, path string, body any, out any) int {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			e.t.Fatalf("decode %q: %v", raw, err)
		}
	}
	return resp.StatusCode
}

func TestProfilesAndHighlight(t *testing.T) {
	e := newEnv(t)
	var page contracts.Page[vendor.ProfileInfo]
	if c := e.do("GET", "/api/v1/vendors", nil, &page); c != 200 || len(page.Items) < 5 {
		t.Fatalf("list %d %d", c, len(page.Items))
	}
	e.do("GET", "/api/v1/vendors?limit=2", nil, &page)
	if len(page.Items) != 2 || page.NextCursor == "" || page.Items[0].ID > page.Items[1].ID {
		t.Fatalf("paged %+v", page)
	}
	if c := e.do("GET", "/api/v1/vendor-profiles", nil, &page); c != 200 {
		t.Fatal("alias")
	}
	if c := e.do("GET", "/api/v1/vendors?limit=x", nil, nil); c != 400 {
		t.Fatal("bad limit")
	}
	var p vendor.Profile
	if c := e.do("GET", "/api/v1/vendors/cisco", nil, &p); c != 200 || p.ID != "cisco" || len(p.Platforms) == 0 {
		t.Fatalf("get %d %+v", c, p.ID)
	}
	if c := e.do("GET", "/api/v1/vendor-profiles/JunOS", nil, &p); c != 200 || p.ID != "juniper" {
		t.Fatalf("alias get %d %s", c, p.ID)
	}
	if c := e.do("GET", "/api/v1/vendors/nope", nil, nil); c != 404 {
		t.Fatal("missing")
	}
	var hs vendor.HighlightSet
	if c := e.do("GET", "/api/v1/vendors/cisco/highlight", nil, &hs); c != 200 || hs.Vendor != "cisco" || len(hs.Rules) == 0 {
		t.Fatalf("highlight %d %+v", c, hs.Vendor)
	}
	hs = vendor.HighlightSet{}
	if c := e.do("GET", "/api/v1/highlight/common", nil, &hs); c != 200 || hs.Vendor != "" || len(hs.Rules) == 0 {
		t.Fatal("common highlight")
	}
	if c := e.do("GET", "/api/v1/highlight/nope", nil, nil); c != 404 {
		t.Fatal("unknown highlight")
	}
	if _, ok := ResolveVendor(e.s.reg(), ""); ok {
		t.Fatal("empty resolved")
	}
	if id, ok := ResolveVendor(e.s.reg(), "Cisco Systems"); ok && id != "cisco" {
		t.Fatal("name resolve")
	}
	if _, err := New(Deps{}); err == nil {
		t.Fatal("nil vendors accepted")
	}
}

func TestSearchAndComplete(t *testing.T) {
	e := newEnv(t)
	var page contracts.Page[vendor.SearchResult]
	if c := e.do("GET", "/api/v1/cli/search?q=show+version&vendor=cisco&limit=5", nil, &page); c != 200 || len(page.Items) == 0 || page.Items[0].Vendor != "cisco" {
		t.Fatalf("search %d %+v", c, page)
	}
	if c := e.do("GET", "/api/v1/cli/search?q=show+version&device_id=d3", nil, &page); c != 200 || len(page.Items) == 0 || page.Items[0].Vendor != "juniper" {
		t.Fatalf("device search %d %+v", c, page)
	}
	if c := e.do("GET", "/api/v1/cli/search?q=zzzzqqq", nil, &page); c != 200 || page.Items == nil {
		t.Fatal("empty search")
	}
	for _, q := range []string{"", "?q=x&limit=0", "?q=x&limit=a", "?q=x&vendor=nope", "?q=" + strings.Repeat("a", 1100)} {
		if c := e.do("GET", "/api/v1/cli/search"+q, nil, nil); c != 400 {
			t.Fatalf("%q → %d", q, c)
		}
	}
	if c := e.do("GET", "/api/v1/cli/search?q=x&device_id=nope", nil, nil); c != 404 {
		t.Fatal("unknown device")
	}
	var sg contracts.Page[vendor.Suggestion]
	if c := e.do("POST", "/api/v1/cli/complete", map[string]any{"vendor": "cisco", "line": "show ver"}, &sg); c != 200 || len(sg.Items) == 0 {
		t.Fatalf("complete %d %+v", c, sg)
	}
	cur := 4
	if c := e.do("POST", "/api/v1/autocomplete", map[string]any{"session_id": "s2", "line": "show xyz", "cursor": cur}, &sg); c != 200 {
		t.Fatalf("alias complete %d", c)
	}
	bad := []map[string]any{
		{"line": "show"},
		{"vendor": "cisco", "line": "show", "cursor": 99},
		{"vendor": "cisco", "line": strings.Repeat("a", 5000)},
		{"vendor": "nope", "line": "x"},
		{"vendor": "cisco", "line": "x", "bogus": 1},
	}
	for _, b := range bad {
		if c := e.do("POST", "/api/v1/cli/complete", b, nil); c != 400 {
			t.Fatalf("%v → %d", b, c)
		}
	}
	if c := e.do("POST", "/api/v1/cli/complete", map[string]any{"session_id": "boom", "line": "x"}, nil); c != 500 {
		t.Fatalf("resolver error → %d", c)
	}
	if c := e.do("POST", "/api/v1/cli/complete", map[string]any{"session_id": "none", "line": "x"}, nil); c != 404 {
		t.Fatal("session without device")
	}
	// Without mappings configured.
	e2 := newEnv(t, func(d *Deps) { d.SessionDevice = nil; d.Devices = nil })
	if c := e2.do("POST", "/api/v1/cli/complete", map[string]any{"session_id": "s1", "line": "x"}, nil); c != 503 {
		t.Fatal("no session mapping")
	}
	if c := e2.do("POST", "/api/v1/cli/complete", map[string]any{"device_id": "d1", "line": "x"}, nil); c != 503 {
		t.Fatal("no device store")
	}
}

func TestFingerprint(t *testing.T) {
	e := newEnv(t)
	var res FingerprintResponse
	if c := e.do("POST", "/api/v1/devices/d1/fingerprint", nil, &res); c != 200 {
		t.Fatalf("fingerprint %d", c)
	}
	if res.Result.Vendor != "cisco" || !res.Saved || res.Inventory.Hostname.Value != "SW-LAB-A" || res.Inventory.Serial.Value != "FT000001" || res.SessionID != "s1" {
		t.Fatalf("result %+v", res)
	}
	if e.dev.profile != "cisco" || len(res.Applied) == 0 {
		t.Fatalf("saved profile %q applied %v", e.dev.profile, res.Applied)
	}
	// Locked / manual fields are reported, not overwritten.
	res = FingerprintResponse{}
	e.do("POST", "/api/v1/devices/d2/fingerprint", map[string]any{"session_id": "s1", "dry_run": true}, &res)
	if res.Inventory.Hostname.Value != "mine" || res.Inventory.Serial.Value != "FT999999" || res.Saved {
		t.Fatalf("locked overwritten %+v", res.Inventory)
	}
	if strings.Join(res.NotApplied, ",") != "hostname,serial" {
		t.Fatalf("not applied %v", res.NotApplied)
	}
	// Probes: d3 output has no evidence; passive probe only by default.
	res = FingerprintResponse{}
	e.do("POST", "/api/v1/devices/d3/fingerprint", map[string]any{"probe": true}, &res)
	if len(res.ProbesSent) == 0 || res.ProbeError != "" {
		t.Fatalf("probes %+v", res)
	}
	for _, s := range e.br.sent {
		if s.Principal.Source != contracts.SourceREST || string(s.Data) != "\r" {
			t.Fatalf("probe %q from %s", s.Data, s.Principal.Source)
		}
	}
	if res.Result.Vendor != "cisco" {
		t.Fatalf("probe output not used %+v", res.Result)
	}
	e.br.sent = nil
	e.do("POST", "/api/v1/devices/d3/fingerprint", map[string]any{"probe": true, "active": true}, &res)
	active := false
	for _, s := range e.br.sent {
		if strings.HasPrefix(string(s.Data), "show") && strings.HasSuffix(string(s.Data), "\r") {
			active = true
		}
	}
	if !active {
		t.Fatalf("no active probe sent: %+v", e.br.sent)
	}
	e.br.sendErr = errors.New("tx denied")
	e.do("POST", "/api/v1/devices/d3/fingerprint", map[string]any{"probe": true}, &res)
	if res.ProbeError == "" {
		t.Fatal("probe error not reported")
	}
	e.br.sendErr, e.br.attachErr = nil, errors.New("no session")
	e.do("POST", "/api/v1/devices/d3/fingerprint", map[string]any{"probe": true}, &res)
	if res.ProbeError == "" {
		t.Fatal("attach error not reported")
	}
	if c := e.do("POST", "/api/v1/devices/nope/fingerprint", nil, nil); c != 404 {
		t.Fatal("unknown device")
	}
	if c := e.do("POST", "/api/v1/devices/d1/fingerprint", "{", nil); c != 400 {
		t.Fatal("bad body")
	}
	e.dev.saveErr = errors.New("db")
	e.dev.devs["d4"] = contracts.Device{ID: "d4"}
	if c := e.do("POST", "/api/v1/devices/d4/fingerprint", map[string]any{"session_id": "s1"}, nil); c != 500 {
		t.Fatal("save error")
	}
	e.dev.saveErr = nil

	e2 := newEnv(t, func(d *Deps) {
		d.DeviceSession = nil
		d.Broker = nil
		d.Output = fakeOutput{err: errors.New("ring gone")}
	})
	if c := e2.do("POST", "/api/v1/devices/d1/fingerprint", nil, nil); c != 400 {
		t.Fatal("no session")
	}
	if c := e2.do("POST", "/api/v1/devices/d1/fingerprint", map[string]any{"session_id": "s1"}, nil); c != 500 {
		t.Fatal("output error")
	}
	e3 := newEnv(t, func(d *Deps) { d.Broker = nil; d.Output = nil })
	res = FingerprintResponse{}
	e3.do("POST", "/api/v1/devices/d1/fingerprint", map[string]any{"probe": true}, &res)
	if res.ProbeError == "" || res.Result.Vendor != "" {
		t.Fatalf("no broker %+v", res)
	}
	e4 := newEnv(t, func(d *Deps) { d.Devices = nil })
	if c := e4.do("POST", "/api/v1/devices/d1/fingerprint", nil, nil); c != 503 {
		t.Fatal("no device store")
	}
	e5 := newEnv(t, func(d *Deps) {
		d.DeviceSession = func(context.Context, string) (string, error) { return "", errors.New("x") }
	})
	if c := e5.do("POST", "/api/v1/devices/d1/fingerprint", nil, nil); c != 500 {
		t.Fatal("device session error")
	}
	if tail([]byte("abcdef"), 2)[0] != 'e' {
		t.Fatal("tail")
	}
}

func TestProbeContextAndBounds(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.MaxOutput = 8; d.ProbeWait = time.Second })
	out, sent, err := e.s.probe(context.Background(), "s1", contracts.Device{}, false, contracts.Principal{Source: contracts.SourceWeb})
	if err != nil || len(sent) == 0 || len(out) > 8 {
		t.Fatalf("bounded %d %v %v", len(out), sent, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.br.reply = ""
	go func() { time.Sleep(20 * time.Millisecond); cancel() }()
	e2 := newEnv(t, func(d *Deps) { d.ProbeWait = 10 * time.Second })
	e2.br.reply = ""
	if _, _, err := e2.s.probe(ctx, "s1", contracts.Device{}, false, contracts.Principal{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("ctx %v", err)
	}
	// Closed subscription ends collection.
	e3 := newEnv(t)
	b := &closingBroker{}
	e3.s.d.Broker = b
	if _, _, err := e3.s.probe(context.Background(), "s1", contracts.Device{}, false, contracts.Principal{}); err != nil {
		t.Fatal(err)
	}
}

type closingBroker struct{ contracts.Broker }

func (c *closingBroker) Attach(context.Context, string, contracts.Principal, uint64, bool) (contracts.Subscription, error) {
	ch := make(chan contracts.Frame)
	close(ch)
	return &fakeSub{ch: ch}, nil
}
func (c *closingBroker) Send(context.Context, string, contracts.TXRequest) error { return nil }

func TestAuthzDenied(t *testing.T) {
	e := newEnv(t, func(d *Deps) {
		d.Authz = authz.Func(func(contracts.Principal, string, string) error { return contracts.Errf(contracts.ErrForbidden, "no") })
	})
	for _, p := range [][2]string{
		{"GET", "/api/v1/vendors"}, {"GET", "/api/v1/vendors/cisco"}, {"GET", "/api/v1/vendors/cisco/highlight"},
		{"GET", "/api/v1/cli/search?q=x"}, {"POST", "/api/v1/cli/complete"}, {"POST", "/api/v1/devices/d1/fingerprint"},
	} {
		if c := e.do(p[0], p[1], nil, nil); c != 403 {
			t.Fatalf("%v → %d", p, c)
		}
	}
}

func TestAdapters(t *testing.T) {
	vs := vendors(t)
	ctx := context.Background()
	rules, err := RiskRuleSource(vs)(ctx)
	if err != nil || len(rules) == 0 {
		t.Fatal("rules")
	}
	ids := map[string]bool{}
	for _, r := range rules {
		if !(strings.HasPrefix(r.ID, "vendor.") || strings.HasPrefix(r.ID, "global.")) || ids[r.ID] {
			t.Fatalf("rule id %q", r.ID)
		}
		ids[r.ID] = true
	}
	if red, _ := RedactionSource(vs)(ctx); len(red) == 0 {
		t.Fatal("redaction")
	}
	pp := NewProcedureProvider(vs)
	chain := configmgmt.ChainProviders(pp, configmgmt.Builtins())
	for _, tc := range []struct{ vendor, platform string }{
		{"cisco", "ios"}, {"cisco", "nxos"}, {"ios", ""}, {"juniper", ""}, {"fortinet", ""}, {"arista", ""}, {"paloalto", ""}, {"mikrotik", ""}, {"huawei", ""},
	} {
		p, err := chain.Procedure(ctx, tc.vendor, tc.platform)
		if err != nil {
			t.Fatalf("%v: %v", tc, err)
		}
		if p.Prompt == "" || p.Capture.Command == "" || p.Deploy.DefaultStrategy == "" || len(p.Deploy.Strategies) == 0 {
			t.Fatalf("%v: incomplete %+v", tc, p)
		}
		for _, c := range p.Confirms {
			if !strings.HasSuffix(c.Response, "\r") {
				t.Fatalf("%v: confirm %q without Enter", tc, c.Response)
			}
		}
	}
	cisco, _ := pp.Procedure(ctx, "cisco", "ios")
	if cisco.Deploy.DefaultStrategy != configmgmt.StrategyMerge || len(cisco.Deploy.ConfigEnter) == 0 || cisco.PagerPattern == "" {
		t.Fatalf("cisco %+v", cisco.Deploy)
	}
	junos, _ := pp.Procedure(ctx, "junos", "")
	if junos.Deploy.DefaultStrategy != configmgmt.StrategyCommit || junos.Deploy.CommitConfirmed == "" {
		t.Fatalf("junos %+v", junos.Deploy)
	}
	if _, err := pp.Procedure(ctx, "nope", ""); err == nil {
		t.Fatal("unknown vendor")
	}
	if p, err := chain.Procedure(ctx, "nope-but-builtin", ""); err == nil {
		t.Fatalf("chain %+v", p)
	}
	// Generic commit mapping (no built-in commit recipe).
	cp := vendor.CaptureProcedure{Prompt: "> $", CaptureCommand: "show", Platforms: []string{"x"}, Deploy: vendor.Deploy{
		Strategy: vendor.DeployCommit, Mode: "replace", Enter: []string{"configure"}, Load: []string{"load"}, LoadEnd: []string{"\x04"},
		Commit: []string{"commit"}, Exit: []string{"exit"}, Rollback: []string{"rollback {checkpoint}"}, Confirm: map[string]string{"b?": "yes", "a?": "y\r"},
	}}
	p := toProcedure("v", "", cp, configmgmt.Procedure{}, false)
	if p.Platform != "x" || p.Deploy.LoadReplace != "load" || p.Deploy.LoadEnd != "\x04" || len(p.Deploy.CommitConfirm) != 2 || len(p.Rollback.Commands) != 0 {
		t.Fatalf("generic commit %+v", p)
	}
	if p.Confirms[0].Pattern != "a?" || p.Confirms[1].Response != "yes\r" {
		t.Fatalf("confirms %+v", p.Confirms)
	}
	cp.Deploy.Mode, cp.Deploy.Rollback = "merge", []string{"rollback 1"}
	p = toProcedure("v", "", cp, configmgmt.Procedure{}, false)
	if p.Deploy.LoadMerge != "load" || len(p.Rollback.Commands) != 1 {
		t.Fatalf("merge commit %+v", p)
	}
	cp.Deploy = vendor.Deploy{Strategy: vendor.DeployPaste}
	base := configmgmt.CiscoIOSProcedure()
	p = toProcedure("cisco", "ios", cp, base, true)
	if p.Deploy.DefaultStrategy != configmgmt.StrategyPaste || p.Rollback.GenericStrategy != configmgmt.StrategyPaste || len(p.Deploy.Checkpoint) == 0 || len(p.Confirms) == 0 {
		t.Fatalf("paste with base %+v", p)
	}
}

func callTool(t *testing.T, p mcp.ToolProvider, name string, args any) (*mcp.Result, error) {
	t.Helper()
	for _, tool := range p.Tools() {
		if tool.Name == name {
			raw, _ := json.Marshal(args)
			return tool.Handler(context.Background(), mcp.Call{Principal: contracts.Principal{Name: "anonymous", Source: contracts.SourceMCP, ClientID: "m1"}, Args: raw})
		}
	}
	t.Fatalf("no tool %s", name)
	return nil, nil
}

func TestMCPTools(t *testing.T) {
	e := newEnv(t)
	p := e.s.MCPTools()
	if len(p.Tools()) != 3 {
		t.Fatal("tool count")
	}
	for _, tool := range p.Tools() {
		if !json.Valid(tool.InputSchema) || tool.Annotations == nil {
			t.Fatalf("%s", tool.Name)
		}
	}
	res, err := callTool(t, p, "cli_library_search", map[string]any{"query": "show version", "vendor": "cisco"})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].Text, "cisco") {
		t.Fatalf("search %+v %v", res, err)
	}
	if res, _ := callTool(t, p, "cli_library_search", map[string]any{"query": "zzqqxx", "vendor": "cisco"}); !strings.Contains(res.Content[0].Text, "no matching") {
		t.Fatal("empty")
	}
	if res, _ := callTool(t, p, "cli_library_search", map[string]any{"query": "x", "vendor": "nope"}); !res.IsError {
		t.Fatal("bad vendor")
	}
	if _, err := callTool(t, p, "cli_library_search", map[string]any{"query": " "}); !mcp.IsInvalidParams(err) {
		t.Fatal("blank query")
	}
	if _, err := callTool(t, p, "cli_library_search", map[string]any{"x": 1}); err == nil {
		t.Fatal("bad args")
	}
	res, err = callTool(t, p, "autocomplete", map[string]any{"session_id": "s2", "line": "show ver"})
	if err != nil || res.IsError {
		t.Fatalf("complete %+v %v", res, err)
	}
	if res, _ := callTool(t, p, "autocomplete", map[string]any{"line": "x"}); !res.IsError {
		t.Fatal("no vendor")
	}
	if _, err := callTool(t, p, "autocomplete", map[string]any{"x": 1}); err == nil {
		t.Fatal("bad args")
	}
	e.br.sent = nil
	res, err = callTool(t, p, "fingerprint_device", map[string]any{"session_id": "s2", "probe": true})
	if err != nil || res.IsError {
		t.Fatalf("fingerprint %+v %v", res, err)
	}
	fr := res.StructuredContent.(FingerprintResponse)
	if fr.DeviceID != "d3" || fr.Result.Vendor != "cisco" || len(e.br.sent) == 0 || e.br.sent[0].Principal.Source != contracts.SourceMCP {
		t.Fatalf("fingerprint %+v", fr)
	}
	if res, _ := callTool(t, p, "fingerprint_device", map[string]any{"session_id": "none"}); !res.IsError {
		t.Fatal("unknown session")
	}
	if _, err := callTool(t, p, "fingerprint_device", map[string]any{}); !mcp.IsInvalidParams(err) {
		t.Fatal("missing session")
	}
	if _, err := callTool(t, p, "fingerprint_device", map[string]any{"x": 1}); err == nil {
		t.Fatal("bad args")
	}
}
