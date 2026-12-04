package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/api/apitest"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type fakeAgent struct{ err error }

func (f fakeAgent) USBTopology(context.Context) (contracts.USBNode, error) {
	return contracts.USBNode{Kind: "root", Path: "usb1"}, f.err
}
func (f fakeAgent) Identify(context.Context, string, time.Duration) error { return nil }

type tenv struct {
	t   *testing.T
	s   *Server
	fb  *apitest.FakeBroker
	srv *httptest.Server
	sid string // MCP session id after initialize
}

func newTEnv(t *testing.T, agent api.Agent) *tenv {
	fb := apitest.NewFakeBroker()
	deps := CoreDeps{
		Broker:    fb,
		Adapters:  api.NewMemAdapterRepo(contracts.Adapter{ID: "a1", Name: "CONSOLE-01", Configured: true}),
		Devices:   api.NewMemDeviceRepo(),
		Bookmarks: api.NewMemBookmarkRepo(),
		Agent:     agent,
	}
	_, _ = deps.Devices.CreateDevice(context.Background(), contracts.Device{Name: "FGT-LAB-A", Groups: []string{"g1"}})
	s := NewServer(Options{Version: "test"})
	if err := s.Register(Core(deps)); err != nil {
		t.Fatal(err)
	}
	s.RegisterResources(CoreResources(deps))
	srv := httptest.NewServer(authz.Middleware(s))
	t.Cleanup(srv.Close)
	return &tenv{t: t, s: s, fb: fb, srv: srv}
}

type rpcOut struct {
	status int
	hdr    http.Header
	raw    []byte
	m      map[string]any
}

func (o rpcOut) result() map[string]any { r, _ := o.m["result"].(map[string]any); return r }
func (o rpcOut) errCode() int {
	e, _ := o.m["error"].(map[string]any)
	c, _ := e["code"].(float64)
	return int(c)
}

func (e *tenv) post(body string, hdr ...string) rpcOut {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.srv.URL+"/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if e.sid != "" {
		req.Header.Set(HeaderSessionID, e.sid)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	o := rpcOut{status: res.StatusCode, hdr: res.Header, raw: raw}
	_ = json.Unmarshal(raw, &o.m)
	return o
}

var idCounter int

func (e *tenv) call(method string, params any) rpcOut {
	e.t.Helper()
	idCounter++
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": idCounter, "method": method, "params": params})
	return e.post(string(b), HeaderProtocolVersion, LatestProtocolVersion)
}

func (e *tenv) tool(name string, args any) (map[string]any, rpcOut) {
	e.t.Helper()
	o := e.call("tools/call", map[string]any{"name": name, "arguments": args})
	return o.result(), o
}

func (e *tenv) initialize(version string) rpcOut {
	o := e.post(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + version + `","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`)
	e.sid = o.hdr.Get(HeaderSessionID)
	return o
}

func structured(r map[string]any) map[string]any {
	s, _ := r["structuredContent"].(map[string]any)
	return s
}

func text(r map[string]any) string {
	c, _ := r["content"].([]any)
	if len(c) == 0 {
		return ""
	}
	return c[0].(map[string]any)["text"].(string)
}

func TestInitializeNegotiation(t *testing.T) {
	cases := []struct{ ask, want string }{
		{"2025-06-18", "2025-06-18"},
		{"2025-03-26", "2025-03-26"},
		{"2024-11-05", LatestProtocolVersion},
		{"", LatestProtocolVersion},
	}
	for _, c := range cases {
		e := newTEnv(t, nil)
		o := e.initialize(c.ask)
		r := o.result()
		if o.status != 200 || r["protocolVersion"] != c.want || e.sid == "" {
			t.Fatalf("%s: %d %s", c.ask, o.status, o.raw)
		}
		caps := r["capabilities"].(map[string]any)
		if caps["tools"] == nil || caps["resources"] == nil || r["serverInfo"].(map[string]any)["version"] != "test" {
			t.Fatalf("%s", o.raw)
		}
	}
	e := newTEnv(t, nil)
	if o := e.post(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":[1]}`); o.errCode() != codeInvalidParams {
		t.Fatalf("%s", o.raw)
	}
}

func TestTransport(t *testing.T) {
	e := newTEnv(t, nil)
	e.initialize(LatestProtocolVersion)
	// notification -> 202, no body
	if o := e.post(`{"jsonrpc":"2.0","method":"notifications/initialized"}`); o.status != 202 || len(o.raw) != 0 {
		t.Fatalf("%d %s", o.status, o.raw)
	}
	// client response to a server request -> 202
	if o := e.post(`{"jsonrpc":"2.0","id":9,"result":{}}`); o.status != 202 {
		t.Fatalf("%d", o.status)
	}
	if o := e.call("ping", nil); o.status != 200 || o.result() == nil {
		t.Fatalf("%s", o.raw)
	}
	// unsupported protocol header
	if o := e.post(`{"jsonrpc":"2.0","id":1,"method":"ping"}`, HeaderProtocolVersion, "1999-01-01"); o.status != 400 {
		t.Fatalf("%d", o.status)
	}
	// unknown session id
	if o := e.post(`{"jsonrpc":"2.0","id":1,"method":"ping"}`, HeaderSessionID, "nope"); o.status != 404 {
		t.Fatalf("%d", o.status)
	}
	// missing session id is tolerated
	sid := e.sid
	e.sid = ""
	if o := e.call("ping", nil); o.status != 200 {
		t.Fatalf("%d", o.status)
	}
	e.sid = sid
	// bad JSON / empty / wrong jsonrpc / unknown method
	if o := e.post(`{nope`); o.status != 400 || o.errCode() != codeParse {
		t.Fatalf("%s", o.raw)
	}
	if o := e.post(`   `); o.status != 400 {
		t.Fatalf("%d", o.status)
	}
	if o := e.post(`{"jsonrpc":"1.0","id":1,"method":"ping"}`); o.errCode() != codeInvalidRequest {
		t.Fatalf("%s", o.raw)
	}
	if o := e.call("does/not/exist", nil); o.errCode() != codeMethodNotFound {
		t.Fatalf("%s", o.raw)
	}
	// batch (2025-03-26 clients)
	o := e.post(`[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/x"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]`)
	var arr []map[string]any
	if err := json.Unmarshal(o.raw, &arr); err != nil || len(arr) != 2 {
		t.Fatalf("batch: %s", o.raw)
	}
	if o := e.post(`[]`); o.status != 400 {
		t.Fatalf("empty batch %d", o.status)
	}
	if o := e.post(`[1,2`); o.status != 400 {
		t.Fatalf("bad batch %d", o.status)
	}
	if o := e.post(`[{"jsonrpc":"2.0","method":"notifications/x"}]`); o.status != 202 {
		t.Fatalf("notification batch %d", o.status)
	}
	// oversize
	if o := e.post(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"x":"` + strings.Repeat("a", 2<<20) + `"}}`); o.status != 413 {
		t.Fatalf("oversize %d", o.status)
	}
	// Origin checks (DNS rebinding)
	if o := e.post(`{"jsonrpc":"2.0","id":1,"method":"ping"}`, "Origin", "http://evil.example"); o.status != 403 {
		t.Fatalf("evil origin %d", o.status)
	}
	if o := e.post(`{"jsonrpc":"2.0","id":1,"method":"ping"}`, "Origin", "::bad"); o.status != 403 {
		t.Fatalf("bad origin %d", o.status)
	}
	if o := e.post(`{"jsonrpc":"2.0","id":1,"method":"ping"}`, "Origin", e.srv.URL); o.status != 200 {
		t.Fatalf("same origin %d", o.status)
	}
	// GET (no SSE) and DELETE
	res, _ := http.Get(e.srv.URL + "/mcp")
	if res.StatusCode != 405 {
		t.Fatalf("GET %d", res.StatusCode)
	}
	res.Body.Close()
	del := func(sid string) int {
		req, _ := http.NewRequest("DELETE", e.srv.URL+"/mcp", nil)
		req.Header.Set(HeaderSessionID, sid)
		res, _ := http.DefaultClient.Do(req)
		res.Body.Close()
		return res.StatusCode
	}
	if del(e.sid) != 204 || del(e.sid) != 404 {
		t.Fatal("delete session")
	}
}

func TestAllowedOriginsAndSessions(t *testing.T) {
	s := NewServer(Options{AllowedOrigins: []string{"ui.example"}, MaxSessions: 2, SessionIdleTTL: time.Minute})
	r := httptest.NewRequest("POST", "/mcp", nil)
	r.Header.Set("Origin", "https://UI.example")
	if !s.originAllowed(r) {
		t.Fatal("allowed origin refused")
	}
	now := time.Unix(0, 0)
	s.now = func() time.Time { return now }
	a := s.createSession("v", "c", "")
	s.createSession("v", "c", "")
	s.createSession("v", "c", "") // evicts a
	if s.SessionCount() != 2 || s.lookupSession(a) != nil {
		t.Fatal("session bound")
	}
	b := s.createSession("v", "c", "")
	now = now.Add(2 * time.Minute)
	if s.lookupSession(b) != nil {
		t.Fatal("idle session not expired")
	}
}

func TestToolsList(t *testing.T) {
	e := newTEnv(t, nil)
	e.initialize(LatestProtocolVersion)
	o := e.call("tools/list", nil)
	tools := o.result()["tools"].([]any)
	want := []string{"list_adapters", "list_devices", "list_sessions", "open_session", "read_output", "send_input",
		"send_and_expect", "close_session", "send_break", "set_tx_mode", "add_bookmark", "get_usb_topology"}
	if len(tools) != len(want) {
		t.Fatalf("%d tools", len(tools))
	}
	for i, tl := range tools {
		m := tl.(map[string]any)
		if m["name"] != want[i] {
			t.Fatalf("tool %d = %v", i, m["name"])
		}
		sch := m["inputSchema"].(map[string]any)
		if sch["type"] != "object" || m["description"] == "" {
			t.Fatalf("%v schema", m["name"])
		}
	}
	if got := e.s.ToolNames(); len(got) != len(want) {
		t.Fatal(got)
	}
}

func TestRegistry(t *testing.T) {
	s := NewServer(Options{})
	h := func(context.Context, Call) (*Result, error) { return nil, nil }
	obj := json.RawMessage(`{"type":"object"}`)
	cases := []struct {
		name string
		tool Tool
		ok   bool
	}{
		{"ok", Tool{Name: "x.ok", InputSchema: obj, Handler: h}, true},
		{"bad name", Tool{Name: "bad name", InputSchema: obj, Handler: h}, false},
		{"no handler", Tool{Name: "y", InputSchema: obj}, false},
		{"bad schema", Tool{Name: "y", InputSchema: json.RawMessage(`{"type":"string"}`), Handler: h}, false},
		{"bad output", Tool{Name: "y", InputSchema: obj, OutputSchema: json.RawMessage(`[]`), Handler: h}, false},
		{"dup", Tool{Name: "x.ok", InputSchema: obj, Handler: h}, false},
	}
	for _, c := range cases {
		err := s.Register(ToolsFunc(func() []Tool { return []Tool{c.tool} }))
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// duplicates within one provider: nothing registered
	err := s.Register(ToolsFunc(func() []Tool {
		return []Tool{{Name: "p1", InputSchema: obj, Handler: h}, {Name: "p1", InputSchema: obj, Handler: h}}
	}))
	if err == nil || len(s.ToolNames()) != 1 {
		t.Fatal("partial registration")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("schema() accepted invalid JSON")
		}
	}()
	schema("{")
}

// A provider from another package (e.g. macros) plugs in the same way.
func TestExternalProviderAndErrors(t *testing.T) {
	e := newTEnv(t, nil)
	obj := json.RawMessage(`{"type":"object"}`)
	var gotP contracts.Principal
	err := e.s.Register(ToolsFunc(func() []Tool {
		return []Tool{
			{Name: "macro.run", InputSchema: obj, Handler: func(ctx context.Context, c Call) (*Result, error) {
				gotP = c.Principal
				return nil, nil
			}},
			{Name: "boom", InputSchema: obj, Handler: func(context.Context, Call) (*Result, error) { panic("x") }},
			{Name: "fail", InputSchema: obj, Handler: func(context.Context, Call) (*Result, error) { return nil, errors.New("plain") }},
			{Name: "nocontent", InputSchema: obj, Handler: func(context.Context, Call) (*Result, error) { return &Result{}, nil }},
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	e.initialize(LatestProtocolVersion)
	if r, _ := e.tool("macro.run", nil); text(r) != "ok" || gotP.Source != contracts.SourceMCP || !strings.HasPrefix(gotP.ClientID, "mcp-") {
		t.Fatalf("%v %+v", r, gotP)
	}
	if _, o := e.tool("boom", nil); o.errCode() != codeInternal {
		t.Fatalf("%s", o.raw)
	}
	if r, _ := e.tool("fail", nil); r["isError"] != true || text(r) != "plain" {
		t.Fatalf("%v", r)
	}
	if r, _ := e.tool("nocontent", nil); r["content"] == nil {
		t.Fatalf("%v", r)
	}
	if _, o := e.tool("nope", nil); o.errCode() != codeInvalidParams {
		t.Fatalf("%s", o.raw)
	}
	if o := e.call("tools/call", map[string]any{}); o.errCode() != codeInvalidParams {
		t.Fatalf("%s", o.raw)
	}
	// explicit client id header wins
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "macro.run"}})
	e.post(string(b), authz.HeaderClientID, "agent-7")
	if gotP.ClientID != "agent-7" {
		t.Fatal(gotP)
	}
	// without a session: generated client id still prefixed
	e.sid = ""
	e.post(string(b))
	if !strings.HasPrefix(gotP.ClientID, "mcp-c-") {
		t.Fatal(gotP)
	}
}

func TestAuthzHook(t *testing.T) {
	fb := apitest.NewFakeBroker()
	s := NewServer(Options{Authz: authz.Func(func(p contracts.Principal, action, res string) error {
		switch action {
		case "mcp.ping":
			return errors.New("no ping")
		case "mcp.tool.list_sessions":
			return errors.New("no tool")
		}
		return nil
	})})
	_ = s.Register(Core(CoreDeps{Broker: fb, Adapters: api.NewMemAdapterRepo(), Devices: api.NewMemDeviceRepo(), Bookmarks: api.NewMemBookmarkRepo()}))
	srv := httptest.NewServer(s)
	defer srv.Close()
	e := &tenv{t: t, s: s, fb: fb, srv: srv}
	if o := e.call("ping", nil); o.errCode() != codeInvalidRequest {
		t.Fatalf("%s", o.raw)
	}
	if r, _ := e.tool("list_sessions", nil); r["isError"] != true || !strings.Contains(text(r), "forbidden") {
		t.Fatalf("%v", r)
	}
}

func TestCoreToolsRoundTrip(t *testing.T) {
	e := newTEnv(t, fakeAgent{})
	e.initialize(LatestProtocolVersion)

	r, _ := e.tool("list_adapters", map[string]any{"configured": true})
	if len(structured(r)["adapters"].([]any)) != 1 {
		t.Fatalf("%v", r)
	}
	r, _ = e.tool("list_devices", map[string]any{"group": "g1"})
	if len(structured(r)["devices"].([]any)) != 1 {
		t.Fatalf("%v", r)
	}
	r, _ = e.tool("open_session", map[string]any{"kind": "serial", "target": "a1"})
	sid, _ := structured(r)["id"].(string)
	if sid == "" {
		t.Fatalf("%v", r)
	}
	r, _ = e.tool("list_sessions", nil)
	if len(structured(r)["sessions"].([]any)) != 1 {
		t.Fatalf("%v", r)
	}
	r, _ = e.tool("send_input", map[string]any{"session_id": sid, "text": "show ver", "append_newline": true})
	if structured(r)["bytes"] != float64(9) {
		t.Fatalf("%v", r)
	}
	// TX was tagged MCP
	sub, _ := e.fb.Attach(context.Background(), sid, contracts.Principal{}, 0+0, false)
	_ = sub.Close()
	_ = e.fb.EmitRX(sid, "\x1b[1mFortiGate\x1b[0m v7.4\r\n")
	r, _ = e.tool("read_output", map[string]any{"session_id": sid, "from_seq": 1})
	if st := structured(r); st["text"] != "FortiGate v7.4\n" || st["next_seq"] != float64(2) {
		t.Fatalf("%v", r)
	}
	r, _ = e.tool("read_output", map[string]any{"session_id": sid, "from_seq": 1, "strip_ansi": false})
	if !strings.Contains(structured(r)["text"].(string), "\x1b[1m") {
		t.Fatalf("%v", r)
	}
	r, _ = e.tool("send_break", map[string]any{"session_id": sid, "duration_ms": 300})
	if r["isError"] == true {
		t.Fatalf("%v", r)
	}
	r, _ = e.tool("set_tx_mode", map[string]any{"session_id": sid, "mode": "exclusive"})
	if st := structured(r); st["tx_mode"] != "exclusive" || !strings.HasPrefix(st["tx_owner"].(string), "mcp-") {
		t.Fatalf("%v", r)
	}
	r, _ = e.tool("add_bookmark", map[string]any{"session_id": sid, "comment": "before upgrade"})
	if st := structured(r); st["created_by"] != "MCP" || st["comment"] != "before upgrade" {
		t.Fatalf("%v", r)
	}
	r, _ = e.tool("get_usb_topology", nil)
	if structured(r)["kind"] != "root" {
		t.Fatalf("%v", r)
	}
	r, _ = e.tool("close_session", map[string]any{"session_id": sid})
	if r["isError"] == true {
		t.Fatalf("%v", r)
	}
	// broker error surfaces as isError with the error envelope
	r, _ = e.tool("send_input", map[string]any{"session_id": sid, "text": "x"})
	if r["isError"] != true || !strings.Contains(text(r), "not_found") {
		t.Fatalf("%v", r)
	}
}

func TestToolArgumentValidation(t *testing.T) {
	e := newTEnv(t, nil)
	sid := e.fb.AddSession(contracts.KindShell, "local")
	bad := []struct {
		tool string
		args any
	}{
		{"list_adapters", map[string]any{"bogus": 1}},
		{"list_devices", map[string]any{"group": 5}},
		{"list_sessions", map[string]any{"x": 1}},
		{"open_session", map[string]any{"kind": "x", "target": "a1"}},
		{"open_session", map[string]any{"kind": "ssh"}},
		{"open_session", map[string]any{"kind": "ssh", "target": "p", "title": strings.Repeat("t", 200)}},
		{"open_session", "not an object"},
		{"read_output", map[string]any{}},
		{"read_output", map[string]any{"session_id": sid, "wait_ms": 999999}},
		{"read_output", map[string]any{"session_id": sid, "wait_ms": -1}},
		{"read_output", map[string]any{"session_id": sid, "max_bytes": 5 << 20}},
		{"read_output", map[string]any{"session_id": sid, "from_seq": -1}},
		{"send_input", map[string]any{"session_id": sid}},
		{"send_input", map[string]any{"text": "x"}},
		{"send_input", map[string]any{"session_id": sid, "text": strings.Repeat("x", 70<<10)}},
		{"send_and_expect", map[string]any{"session_id": sid, "text": "x"}},
		{"send_and_expect", map[string]any{"text": "x", "expect_regex": "y"}},
		{"send_and_expect", map[string]any{"session_id": sid, "text": "x", "expect_regex": "("}},
		{"send_and_expect", map[string]any{"session_id": sid, "text": "x", "expect_regex": strings.Repeat("a", 2000)}},
		{"send_and_expect", map[string]any{"session_id": sid, "text": "x", "expect_regex": "y", "timeout_ms": 999999}},
		{"send_and_expect", map[string]any{"session_id": sid, "text": "x", "expect_regex": "y", "max_bytes": -1}},
		{"send_and_expect", map[string]any{"session_id": sid, "text": "", "expect_regex": "y", "append_newline": false}},
		{"send_and_expect", map[string]any{"x": 1}},
		{"close_session", map[string]any{}},
		{"close_session", map[string]any{"x": 1}},
		{"send_break", map[string]any{"session_id": sid, "duration_ms": 50000}},
		{"send_break", map[string]any{}},
		{"send_break", map[string]any{"x": 1}},
		{"set_tx_mode", map[string]any{"session_id": sid, "mode": "x"}},
		{"set_tx_mode", map[string]any{"mode": "shared"}},
		{"set_tx_mode", map[string]any{"x": 1}},
		{"add_bookmark", map[string]any{}},
		{"add_bookmark", map[string]any{"session_id": sid, "comment": strings.Repeat("c", 1100)}},
		{"add_bookmark", map[string]any{"x": 1}},
		{"get_usb_topology", map[string]any{"x": 1}},
	}
	for _, b := range bad {
		if _, o := e.tool(b.tool, b.args); o.errCode() != codeInvalidParams {
			t.Errorf("%s %v: %s", b.tool, b.args, o.raw)
		}
	}
	e.fb.Fail = func(m string) error {
		if m == "OpenSession" {
			return contracts.Errf(contracts.ErrNotFound, "adapter not found")
		}
		return nil
	}
	if r, _ := e.tool("open_session", map[string]any{"kind": "serial", "target": "zz"}); r["isError"] != true {
		t.Fatalf("%v", r)
	}
	e.fb.Fail = nil
	// agent missing / failing
	if r, _ := e.tool("get_usb_topology", nil); r["isError"] != true {
		t.Fatalf("%v", r)
	}
	e2 := newTEnv(t, fakeAgent{err: contracts.Errf(contracts.ErrUnavailable, "down")})
	if r, _ := e2.tool("get_usb_topology", nil); r["isError"] != true {
		t.Fatalf("%v", r)
	}
}

func TestBrokerFailuresSurface(t *testing.T) {
	e := newTEnv(t, nil)
	sid := e.fb.AddSession(contracts.KindShell, "local")
	e.fb.Fail = func(m string) error { return contracts.Errf(contracts.ErrUnavailable, m+" down") }
	for _, c := range []struct {
		tool string
		args map[string]any
	}{
		{"list_sessions", nil},
		{"open_session", map[string]any{"kind": "shell", "target": "local"}},
		{"read_output", map[string]any{"session_id": sid}},
		{"send_and_expect", map[string]any{"session_id": sid, "text": "x", "expect_regex": "y"}},
		{"close_session", map[string]any{"session_id": sid}},
		{"send_break", map[string]any{"session_id": sid}},
		{"set_tx_mode", map[string]any{"session_id": sid, "mode": "shared"}},
		{"add_bookmark", map[string]any{"session_id": sid}},
	} {
		if r, _ := e.tool(c.tool, c.args); r["isError"] != true {
			t.Errorf("%s: %v", c.tool, r)
		}
	}
	// Send fails after attach in send_and_expect; GetSession fails after SetTXMode
	e.fb.Fail = func(m string) error {
		if m == "Send" || m == "GetSession" {
			return contracts.Errf(contracts.ErrTXDenied, "denied")
		}
		return nil
	}
	if r, _ := e.tool("send_and_expect", map[string]any{"session_id": sid, "text": "x", "expect_regex": "y"}); r["isError"] != true {
		t.Fatalf("%v", r)
	}
	if r, _ := e.tool("set_tx_mode", map[string]any{"session_id": sid, "mode": "shared"}); r["isError"] != true {
		t.Fatalf("%v", r)
	}
}

func TestSendAndExpect(t *testing.T) {
	e := newTEnv(t, nil)
	sid := e.fb.AddSession(contracts.KindShell, "local")
	var mu sync.Mutex
	var sent []string
	e.fb.OnSend = func(id string, d []byte) {
		mu.Lock()
		sent = append(sent, string(d))
		mu.Unlock()
		go func() {
			time.Sleep(20 * time.Millisecond)
			_ = e.fb.EmitRX(id, "get system status\r\n")
			time.Sleep(20 * time.Millisecond)
			_ = e.fb.EmitRX(id, "Version: \x1b[32mFortiGate-60F v7.4.3\x1b[0m\r\nFGT-LAB-A # ")
		}()
	}
	r, _ := e.tool("send_and_expect", map[string]any{"session_id": sid, "text": "get system status",
		"expect_regex": `v(\d+)\.(\d+)\.(\d+)[\s\S]*# $`, "timeout_ms": 5000})
	st := structured(r)
	if r["isError"] == true || st["matched"] != true {
		t.Fatalf("%v", r)
	}
	if g := st["groups"].([]any); len(g) != 3 || g[0] != "7" || g[2] != "3" {
		t.Fatalf("groups %v", g)
	}
	if !strings.Contains(st["output"].(string), "FGT-LAB-A # ") || st["next_seq"].(float64) < 3 {
		t.Fatalf("%v", st)
	}
	mu.Lock()
	if sent[0] != "get system status\r" {
		t.Fatalf("sent %q", sent)
	}
	mu.Unlock()

	// timeout: isError with partial output, bounded buffer
	r, _ = e.tool("send_and_expect", map[string]any{"session_id": sid, "text": "x", "append_newline": false,
		"expect_regex": "never", "timeout_ms": 200, "max_bytes": 10})
	st = structured(r)
	if r["isError"] != true || st["matched"] != false || st["truncated"] != true || len(st["output"].(string)) > 10 {
		t.Fatalf("%v", r)
	}
	if !strings.Contains(text(r), "timeout") {
		t.Fatalf("%v", text(r))
	}
	// raw mode keeps escapes; session closing mid-wait ends the call
	e.fb.OnSend = func(id string, d []byte) {
		go func() {
			time.Sleep(20 * time.Millisecond)
			_ = e.fb.EmitRX(id, "\x1b[1m")
			_ = e.fb.CloseSession(context.Background(), id, contracts.Principal{})
		}()
	}
	r, _ = e.tool("send_and_expect", map[string]any{"session_id": sid, "text": "x", "expect_regex": "never", "strip_ansi": false})
	if r["isError"] != true || !strings.Contains(text(r), "stream ended") {
		t.Fatalf("%v", r)
	}
}

func TestSendAndExpectRaw(t *testing.T) {
	e := newTEnv(t, nil)
	sid := e.fb.AddSession(contracts.KindShell, "local")
	e.fb.OnSend = func(id string, d []byte) {
		go func() { _ = e.fb.EmitRX(id, "\x1b[31mred\x1b[0m") }()
	}
	r, _ := e.tool("send_and_expect", map[string]any{"session_id": sid, "text": "x", "expect_regex": `\x1b\[31m`, "strip_ansi": false, "timeout_ms": 2000})
	if structured(r)["matched"] != true {
		t.Fatalf("%v", r)
	}
}

func TestResources(t *testing.T) {
	e := newTEnv(t, nil)
	sid := e.fb.AddSession(contracts.KindShell, "local")
	_ = e.fb.EmitRX(sid, "first")
	_ = e.fb.EmitRX(sid, "\x1b[2Jboot ok\r\n")
	o := e.call("resources/list", nil)
	res := o.result()["resources"].([]any)
	if len(res) != 2 || res[0].(map[string]any)["uri"] != URIAdapters {
		t.Fatalf("%s", o.raw)
	}
	o = e.call("resources/templates/list", nil)
	if len(o.result()["resourceTemplates"].([]any)) != 1 {
		t.Fatalf("%s", o.raw)
	}
	o = e.call("resources/read", map[string]string{"uri": URIAdapters})
	c := o.result()["contents"].([]any)[0].(map[string]any)
	if c["mimeType"] != "application/json" || !strings.Contains(c["text"].(string), "CONSOLE-01") {
		t.Fatalf("%s", o.raw)
	}
	o = e.call("resources/read", map[string]string{"uri": "csd://sessions/" + sid + "/buffer"})
	c = o.result()["contents"].([]any)[0].(map[string]any)
	if c["text"] != "boot ok\n" { // seq 1 precedes the from_seq=1 cursor (documented limitation)
		t.Fatalf("%s", o.raw)
	}
	for _, uri := range []string{"csd://nope", "csd://sessions//buffer", "csd://sessions/a/b/buffer", "csd://sessions/missing/buffer"} {
		if o := e.call("resources/read", map[string]string{"uri": uri}); o.errCode() != -32002 {
			t.Errorf("%s: %s", uri, o.raw)
		}
	}
	if o := e.call("resources/read", map[string]string{}); o.errCode() != codeInvalidParams {
		t.Fatalf("%s", o.raw)
	}
	e.fb.Fail = func(m string) error { return errors.New("down") }
	if o := e.call("resources/list", nil); o.errCode() != codeInternal {
		t.Fatalf("%s", o.raw)
	}
	if o := e.call("resources/read", map[string]string{"uri": "csd://sessions/" + sid + "/buffer"}); o.errCode() != codeInternal {
		t.Fatalf("%s", o.raw)
	}
}

func TestBufferBounds(t *testing.T) {
	fb := apitest.NewFakeBroker()
	sid := fb.AddSession(contracts.KindShell, "local")
	c := &coreRes{d: CoreDeps{Broker: fb}, idle: time.Second, total: 100 * time.Millisecond}
	if s, err := c.buffer(context.Background(), sid); err != nil || s != "" {
		t.Fatal(s, err) // total deadline bound
	}
	c.idle = time.Second
	c.total = 2 * time.Second
	go func() {
		time.Sleep(30 * time.Millisecond)
		_ = fb.EmitRX(sid, "abc")
		_ = fb.CloseSession(context.Background(), sid, contracts.Principal{})
	}()
	if s, err := c.buffer(context.Background(), sid); err != nil || s != "abc" {
		t.Fatal(s, err) // subscription closed
	}
	// many sessions: listing is bounded
	for i := 0; i < maxListedBuffers+10; i++ {
		fb.AddSession(contracts.KindSSH, "p")
	}
	c.d.Adapters = api.NewMemAdapterRepo()
	rs, _ := c.Resources(context.Background())
	if len(rs) != maxListedBuffers+1 {
		t.Fatal(len(rs))
	}
}

func TestStripANSI(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain", "plain"},
		{"\x1b[1;31mred\x1b[0m", "red"},
		{"a\r\nb\rc", "a\nb\nc"},
		{"\x1b]0;title\x07prompt", "prompt"},
		{"\x1b]0;title\x1b\\x", "x"},
		{"ab\bc", "ac"},
		{"\n\b", "\n"},
		{"é\b!", "!"},
		{"\x1b(Bok\x1b=", "ok"},
		{"tab\there\x00\x07", "tab\there"},
		{"bad\xffutf", "bad�utf"},
	}
	for _, c := range cases {
		if got := StripANSI(c.in); got != c.want {
			t.Errorf("%q: got %q want %q", c.in, got, c.want)
		}
	}
}

func TestTailBufferAndHelpers(t *testing.T) {
	b := newTailBuffer(5)
	b.Write([]byte("abc"))
	if b.truncated || b.String() != "abc" {
		t.Fatal(b.String())
	}
	b.Write([]byte("defg"))
	if !b.truncated || b.String() != "cdefg" {
		t.Fatal(b.String())
	}
	if DecodeArgs(nil, &struct{}{}) != nil || DecodeArgs(json.RawMessage("null"), &struct{}{}) != nil {
		t.Fatal("empty args")
	}
	if !IsInvalidParams(DecodeArgs(json.RawMessage(`{"a":1}`), &struct{}{})) {
		t.Fatal("unknown field")
	}
	if IsInvalidParams(errors.New("x")) {
		t.Fatal("plain error")
	}
	r := ErrorResult(contracts.Errf(contracts.ErrLocked, "held"), nil)
	if !r.IsError || !strings.Contains(r.Content[0].Text, `"locked"`) {
		t.Fatal(r)
	}
	txt := renderFrames([]contracts.Frame{
		{Dir: contracts.DirRX, Data: []byte("a")},
		{Dir: contracts.DirTX, Data: []byte("hidden")},
		{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvGap, Count: 3}},
		{Dir: contracts.DirEvent},
		{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvBreak}},
	}, false)
	if txt != "a\n[gap 3]\n\n[break]\n" {
		t.Fatalf("%q", txt)
	}
	if _, err := inputBytes("", false); err == nil {
		t.Fatal("empty input")
	}
	var buf bytes.Buffer
	_ = json.NewEncoder(&buf).Encode(Tool{Name: "x", InputSchema: json.RawMessage(`{"type":"object"}`)})
	if strings.Contains(buf.String(), "Handler") {
		t.Fatal("handler serialised")
	}
}
