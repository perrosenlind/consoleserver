package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/api/apitest"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// roleEnv serves the MCP server behind a fake auth layer that turns the
// X-Test-Role header into an authenticated principal of user X-Test-User.
func roleEnv(t *testing.T) *tenv {
	fb := apitest.NewFakeBroker()
	s := NewServer(Options{Version: "test", AdminTool: func(n string) bool { return n == "list_devices" }})
	if err := s.Register(Core(CoreDeps{Broker: fb, Adapters: api.NewMemAdapterRepo(contracts.Adapter{ID: "a1", Configured: true}),
		Devices: api.NewMemDeviceRepo(), Bookmarks: api.NewMemBookmarkRepo()})); err != nil {
		t.Fatal(err)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := authz.Resolve(r)
		p.UserID, p.Role = r.Header.Get("X-Test-User"), contracts.Role(r.Header.Get("X-Test-Role"))
		s.ServeHTTP(w, r.WithContext(authz.WithPrincipal(r.Context(), p)))
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &tenv{t: t, s: s, fb: fb, srv: srv}
}

func (e *tenv) as(user, role string) func(method string, params any) rpcOut {
	return func(method string, params any) rpcOut {
		e.t.Helper()
		idCounter++
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": idCounter, "method": method, "params": params})
		return e.post(string(b), "X-Test-User", user, "X-Test-Role", role)
	}
}

func TestMCPRoles(t *testing.T) {
	e := roleEnv(t)
	viewer := e.as("u1", "viewer")
	if o := e.post(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
		"X-Test-User", "u1", "X-Test-Role", "viewer"); o.status != 200 {
		t.Fatalf("%s", o.raw)
	}
	e.sid = "" // stateless calls below
	if o := viewer("tools/list", nil); o.result() == nil {
		t.Fatalf("viewer tools/list: %s", o.raw)
	}
	if o := viewer("ping", nil); o.result() == nil {
		t.Fatalf("viewer ping: %s", o.raw)
	}
	// read-only tool allowed, mutating tool refused
	if o := viewer("tools/call", map[string]any{"name": "list_sessions", "arguments": map[string]any{}}); o.result()["isError"] == true {
		t.Fatalf("viewer read-only tool: %s", o.raw)
	}
	o := viewer("tools/call", map[string]any{"name": "send_input", "arguments": map[string]any{"session_id": "s", "data": "x"}})
	if o.result()["isError"] != true || !strings.Contains(text(o.result()), "required_role") {
		t.Fatalf("viewer send_input: %s", o.raw)
	}
	// admin tool
	op := e.as("u2", "operator")
	if o := op("tools/call", map[string]any{"name": "list_devices", "arguments": map[string]any{}}); o.result()["isError"] != true {
		t.Fatalf("operator admin tool: %s", o.raw)
	}
	adm := e.as("u3", "admin")
	if o := adm("tools/call", map[string]any{"name": "list_devices", "arguments": map[string]any{}}); o.result()["isError"] == true {
		t.Fatalf("admin tool: %s", o.raw)
	}
	// local shell needs admin
	o = op("tools/call", map[string]any{"name": "open_session", "arguments": map[string]any{"kind": "shell", "target": "local"}})
	if o.result()["isError"] != true || !strings.Contains(text(o.result()), "admin") {
		t.Fatalf("operator shell: %s", o.raw)
	}
	if o := adm("tools/call", map[string]any{"name": "open_session", "arguments": map[string]any{"kind": "shell", "target": "local"}}); o.result()["isError"] == true {
		t.Fatalf("admin shell: %s", o.raw)
	}
	// unknown role / method outside the viewer set
	if o := e.as("u4", "")("ping", nil); o.errCode() != codeInvalidRequest {
		t.Fatalf("no role: %s", o.raw)
	}
	if err := methodAllowed(contracts.Principal{UserID: "u", Role: contracts.RoleViewer}, "custom/write"); err == nil {
		t.Fatal("viewer custom method")
	}
}

func TestMCPSessionBoundToUser(t *testing.T) {
	e := roleEnv(t)
	o := e.post(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
		"X-Test-User", "u1", "X-Test-Role", "operator")
	e.sid = o.hdr.Get(HeaderSessionID)
	if o := e.post(`{"jsonrpc":"2.0","id":2,"method":"ping"}`, "X-Test-User", "u1", "X-Test-Role", "operator"); o.status != 200 {
		t.Fatal(o.status)
	}
	if o := e.post(`{"jsonrpc":"2.0","id":3,"method":"ping"}`, "X-Test-User", "u2", "X-Test-Role", "operator"); o.status != 404 {
		t.Fatalf("other user's session: %d", o.status)
	}
}
