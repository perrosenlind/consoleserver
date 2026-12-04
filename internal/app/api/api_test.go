package api

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/apitest"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type fakeAgent struct {
	mu       sync.Mutex
	err      error
	identify []string
}

func (f *fakeAgent) USBTopology(ctx context.Context) (contracts.USBNode, error) {
	if f.err != nil {
		return contracts.USBNode{}, f.err
	}
	return contracts.USBNode{Kind: "root", Children: []contracts.USBNode{{Kind: "device", Path: "1-1"}}}, nil
}

func (f *fakeAgent) Identify(ctx context.Context, p string, d time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.identify = append(f.identify, p+"/"+d.String())
	return f.err
}

type env struct {
	t     *testing.T
	api   *API
	fb    *apitest.FakeBroker
	ads   *MemAdapterRepo
	agent *fakeAgent
	srv   *httptest.Server
}

func newEnv(t *testing.T, mod ...func(*Deps)) *env {
	t.Helper()
	fb := apitest.NewFakeBroker()
	ads := NewMemAdapterRepo(
		contracts.Adapter{ID: "a1", Name: "CONSOLE-01", Configured: true, Identity: contracts.AdapterIdentity{Key: "usb-serial:0403:6001:FT000001", USBPath: "1-1.4"}},
		contracts.Adapter{ID: "a2", Name: "CONSOLE-02", Configured: false},
		contracts.Adapter{ID: "a3", Name: "CONSOLE-03", Configured: true},
	)
	ag := &fakeAgent{}
	d := Deps{Broker: fb, Adapters: ads, Agent: ag, Version: "test",
		Health: map[string]HealthFunc{"broker": func(context.Context) (contracts.Health, error) {
			return contracts.Health{Component: "broker", Status: "ok"}, nil
		}}}
	for _, m := range mod {
		m(&d)
	}
	a := New(d)
	srv := httptest.NewServer(a)
	t.Cleanup(srv.Close)
	return &env{t: t, api: a, fb: fb, ads: ads, agent: ag, srv: srv}
}

type resp struct {
	status int
	hdr    http.Header
	raw    []byte
	m      map[string]any
}

func (r resp) errCode() string {
	e, _ := r.m["error"].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

func (e *env) do(method, path string, body any, hdr ...string) resp {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		buf, _ := json.Marshal(b)
		rd = bytes.NewReader(buf)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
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
	r := resp{status: res.StatusCode, hdr: res.Header, raw: raw}
	_ = json.Unmarshal(raw, &r.m)
	return r
}

func (e *env) expect(r resp, status int, code string) {
	e.t.Helper()
	if r.status != status || (code != "" && r.errCode() != code) {
		e.t.Fatalf("want %d %s, got %d %s", status, code, r.status, r.raw)
	}
}

func TestStatusFor(t *testing.T) {
	cases := map[contracts.ErrorCode]int{
		contracts.ErrNotFound: 404, contracts.ErrInvalid: 400, contracts.ErrConflict: 409, contracts.ErrLocked: 409,
		contracts.ErrTXDenied: 409, contracts.ErrRiskBlocked: 403, contracts.ErrApprovalRequired: 202,
		contracts.ErrResourceLimit: 429, contracts.ErrUnavailable: 503, contracts.ErrInternal: 500,
		contracts.ErrForbidden: 403, "weird": 500,
	}
	for code, st := range cases {
		if got := StatusFor(code); got != st {
			t.Errorf("%s: %d want %d", code, got, st)
		}
	}
}

func TestAsError(t *testing.T) {
	cases := []struct {
		err  error
		code contracts.ErrorCode
	}{
		{contracts.Errf(contracts.ErrLocked, "x"), contracts.ErrLocked},
		{context.DeadlineExceeded, contracts.ErrUnavailable},
		{context.Canceled, contracts.ErrUnavailable},
		{errors.New("secret detail"), contracts.ErrInternal},
	}
	for _, c := range cases {
		ce := AsError(c.err)
		if ce.Code != c.code {
			t.Errorf("%v: %s", c.err, ce.Code)
		}
		if c.code == contracts.ErrInternal && strings.Contains(ce.Message, "secret") {
			t.Error("internal error leaked")
		}
	}
}

func TestSystemEndpoints(t *testing.T) {
	e := newEnv(t, func(d *Deps) {
		d.Health["agent"] = func(context.Context) (contracts.Health, error) {
			return contracts.Health{}, contracts.Errf(contracts.ErrUnavailable, "down")
		}
	})
	r := e.do("GET", "/api/v1/health", nil)
	e.expect(r, 200, "")
	comps := map[string]map[string]any{}
	for i, c := range r.m["components"].([]any) {
		cm := c.(map[string]any)
		comps[cm["component"].(string)] = cm
		if i == 0 && cm["component"] != "app" {
			t.Fatalf("app not first: %s", r.raw)
		}
	}
	if r.m["status"] != "degraded" || comps["broker"]["status"] != "ok" || comps["agent"]["status"] != "failing" {
		t.Fatalf("%s", r.raw)
	}
	r = e.do("GET", "/api/v1/system/info", nil)
	e.expect(r, 200, "")
	if r.m["version"] != "test" || r.m["platform"] == "" || r.m["arch"] == "" || r.m["timezone"] != "UTC" || r.m["uptime_seconds"] == nil {
		t.Fatalf("%s", r.raw)
	}
	r = e.do("GET", "/api/v1/openapi.yaml", nil)
	if r.status != 200 || !strings.HasPrefix(string(r.raw), "openapi: 3.1") {
		t.Fatalf("openapi %d", r.status)
	}
	e.expect(e.do("GET", "/api/v1/nope", nil), 404, "not_found")
	e.expect(e.do("POST", "/api/v1/health", nil), 404, "not_found")
}

func TestAdapters(t *testing.T) {
	e := newEnv(t)
	r := e.do("GET", "/api/v1/adapters", nil)
	e.expect(r, 200, "")
	if n := len(r.m["items"].([]any)); n != 3 {
		t.Fatalf("items %d", n)
	}
	r = e.do("GET", "/api/v1/adapters?configured=false", nil)
	if items := r.m["items"].([]any); len(items) != 1 || items[0].(map[string]any)["id"] != "a2" {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("GET", "/api/v1/adapters?configured=maybe", nil), 400, "invalid_argument")

	// pagination
	r = e.do("GET", "/api/v1/adapters?limit=2", nil)
	if len(r.m["items"].([]any)) != 2 || r.m["next_cursor"] == nil {
		t.Fatalf("page1 %s", r.raw)
	}
	r = e.do("GET", "/api/v1/adapters?limit=2&cursor="+r.m["next_cursor"].(string), nil)
	if items := r.m["items"].([]any); len(items) != 1 || items[0].(map[string]any)["id"] != "a3" || r.m["next_cursor"] != nil {
		t.Fatalf("page2 %s", r.raw)
	}
	e.expect(e.do("GET", "/api/v1/adapters?limit=0", nil), 400, "invalid_argument")
	e.expect(e.do("GET", "/api/v1/adapters?limit=abc", nil), 400, "invalid_argument")
	e.expect(e.do("GET", "/api/v1/adapters?cursor=!!!", nil), 400, "invalid_argument")
	e.expect(e.do("GET", "/api/v1/adapters?cursor="+base64.RawURLEncoding.EncodeToString([]byte("xx")), nil), 400, "invalid_argument")

	e.expect(e.do("GET", "/api/v1/adapters/a1", nil), 200, "")
	e.expect(e.do("GET", "/api/v1/adapters/zz", nil), 404, "not_found")

	r = e.do("PATCH", "/api/v1/adapters/a2", map[string]any{"name": "CONSOLE-07", "configured": true, "background_logging": true,
		"settings": map[string]any{"baud": 115200, "data_bits": 8, "parity": "none", "stop_bits": 1, "flow": "none"}})
	e.expect(r, 200, "")
	if r.m["name"] != "CONSOLE-07" || r.m["configured"] != true || r.m["background_logging"] != true {
		t.Fatalf("%s", r.raw)
	}
	for _, body := range []any{
		map[string]any{"name": ""},
		map[string]any{"name": " x"},
		map[string]any{"name": strings.Repeat("x", 65)},
		map[string]any{"name": "a\x01"},
		map[string]any{"bogus": 1},
		map[string]any{"settings": map[string]any{"baud": 1}},
		map[string]any{"device_id": "nope"},
		"{not json",
		"",
		`{"name":"a"} {"name":"b"}`,
	} {
		r := e.do("PATCH", "/api/v1/adapters/a2", body)
		if r.status != 400 && r.status != 404 {
			t.Fatalf("body %v: %d %s", body, r.status, r.raw)
		}
	}
	e.expect(e.do("PATCH", "/api/v1/adapters/zz", map[string]any{"name": "x"}), 404, "not_found")
	// wrong content type
	r = e.do("PATCH", "/api/v1/adapters/a1", `{"name":"x"}`, "Content-Type", "text/plain")
	e.expect(r, 400, "invalid_argument")
}

func TestIdentifyAndTopology(t *testing.T) {
	e := newEnv(t)
	e.expect(e.do("POST", "/api/v1/adapters/a1/identify", map[string]any{"duration": "5s"}), 202, "")
	e.expect(e.do("POST", "/api/v1/adapters/a1/identify", nil), 202, "")
	if len(e.agent.identify) != 2 || e.agent.identify[0] != "1-1.4/5s" || e.agent.identify[1] != "1-1.4/10s" {
		t.Fatalf("%v", e.agent.identify)
	}
	e.expect(e.do("POST", "/api/v1/adapters/a1/identify", map[string]any{"duration": "1h"}), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/adapters/a1/identify", map[string]any{"duration": "bad"}), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/adapters/a3/identify", nil), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/adapters/zz/identify", nil), 404, "not_found")
	r := e.do("GET", "/api/v1/usb/topology", nil)
	e.expect(r, 200, "")
	if r.m["kind"] != "root" {
		t.Fatalf("%s", r.raw)
	}
	e.agent.err = contracts.Errf(contracts.ErrUnavailable, "agent down")
	e.expect(e.do("GET", "/api/v1/usb/topology", nil), 503, "unavailable")
	e.expect(e.do("POST", "/api/v1/adapters/a1/identify", nil), 503, "unavailable")

	noAgent := newEnv(t, func(d *Deps) { d.Agent = nil })
	noAgent.expect(noAgent.do("GET", "/api/v1/usb/topology", nil), 503, "unavailable")
	noAgent.expect(noAgent.do("POST", "/api/v1/adapters/a1/identify", nil), 503, "unavailable")
}

func TestDevicesAndGroups(t *testing.T) {
	e := newEnv(t)
	r := e.do("POST", "/api/v1/groups", map[string]any{"name": "HA-Pair-01", "description": "pair", "labels": map[string]string{"site": "lab"}})
	e.expect(r, 201, "")
	gid := r.m["id"].(string)
	if r.hdr.Get("Location") != "/api/v1/groups/"+gid {
		t.Fatal("location")
	}
	e.expect(e.do("POST", "/api/v1/groups", map[string]any{"name": "ha-pair-01"}), 409, "conflict")
	e.expect(e.do("POST", "/api/v1/groups", map[string]any{"name": "x", "id": "forced"}), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/groups", map[string]any{"name": "x", "description": strings.Repeat("d", 1025)}), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/groups", map[string]any{"name": "x", "labels": map[string]string{"": "v"}}), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/groups", map[string]any{}), 400, "invalid_argument")
	e.expect(e.do("GET", "/api/v1/groups/"+gid, nil), 200, "")
	r = e.do("PATCH", "/api/v1/groups/"+gid, map[string]any{"description": "updated", "name": "HA-1", "labels": map[string]string{}})
	if r.status != 200 || r.m["description"] != "updated" || r.m["name"] != "HA-1" {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("PATCH", "/api/v1/groups/"+gid, map[string]any{"name": ""}), 400, "invalid_argument")
	e.expect(e.do("PATCH", "/api/v1/groups/"+gid, map[string]any{"description": strings.Repeat("d", 1025)}), 400, "invalid_argument")
	e.expect(e.do("PATCH", "/api/v1/groups/"+gid, map[string]any{"labels": map[string]string{"": ""}}), 400, "invalid_argument")
	e.expect(e.do("PATCH", "/api/v1/groups/none", map[string]any{"name": "y"}), 404, "not_found")
	r = e.do("GET", "/api/v1/groups", nil)
	if len(r.m["items"].([]any)) != 1 {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("GET", "/api/v1/groups?limit=-1", nil), 400, "invalid_argument")

	r = e.do("POST", "/api/v1/devices", map[string]any{"name": "FGT-LAB-A", "groups": []string{gid}, "labels": map[string]string{"rack": "1"}})
	e.expect(r, 201, "")
	did := r.m["id"].(string)
	e.expect(e.do("POST", "/api/v1/devices", map[string]any{"name": "B", "groups": []string{"nope"}}), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/devices", map[string]any{"name": "B", "id": "x"}), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/devices", map[string]any{"name": ""}), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/devices", map[string]any{"name": "B", "labels": map[string]string{"k": strings.Repeat("v", 300)}}), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/devices", "[]"), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/devices", map[string]any{"name": "FGT-LAB-B"}), 201, "")

	r = e.do("GET", "/api/v1/devices?group="+gid, nil)
	if items := r.m["items"].([]any); len(items) != 1 || items[0].(map[string]any)["id"] != did {
		t.Fatalf("%s", r.raw)
	}
	r = e.do("GET", "/api/v1/devices", nil)
	if len(r.m["items"].([]any)) != 2 {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("GET", "/api/v1/devices?limit=5000", nil), 400, "invalid_argument")
	e.expect(e.do("GET", "/api/v1/devices/"+did, nil), 200, "")
	r = e.do("PATCH", "/api/v1/devices/"+did, map[string]any{"name": "FGT-LAB-A2", "groups": []string{}, "labels": map[string]string{"a": "b"},
		"inventory": map[string]any{"vendor": map[string]any{"value": "Fortinet", "source": "manual", "locked": true}}})
	if r.status != 200 || r.m["name"] != "FGT-LAB-A2" || r.m["groups"] != nil {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("PATCH", "/api/v1/devices/"+did, map[string]any{"groups": []string{"nope"}}), 400, "invalid_argument")
	e.expect(e.do("PATCH", "/api/v1/devices/"+did, map[string]any{"name": " bad"}), 400, "invalid_argument")
	e.expect(e.do("PATCH", "/api/v1/devices/"+did, map[string]any{"labels": map[string]string{"": "x"}}), 400, "invalid_argument")
	e.expect(e.do("PATCH", "/api/v1/devices/none", map[string]any{"name": "x"}), 404, "not_found")
	e.expect(e.do("PATCH", "/api/v1/devices/"+did, "nope"), 400, "invalid_argument")

	// adapter -> device link validated
	e.expect(e.do("PATCH", "/api/v1/adapters/a1", map[string]any{"device_id": did}), 200, "")

	e.expect(e.do("DELETE", "/api/v1/devices/"+did, nil), 204, "")
	e.expect(e.do("DELETE", "/api/v1/devices/"+did, nil), 404, "not_found")
	e.expect(e.do("GET", "/api/v1/devices/"+did, nil), 404, "not_found")
	e.expect(e.do("DELETE", "/api/v1/groups/"+gid, nil), 204, "")
	e.expect(e.do("DELETE", "/api/v1/groups/"+gid, nil), 404, "not_found")
	e.expect(e.do("GET", "/api/v1/groups/"+gid, nil), 404, "not_found")
}

func TestSessionLifecycle(t *testing.T) {
	e := newEnv(t)
	web := []string{authz.HeaderClient, "web", authz.HeaderClientID, "tab-1"}
	r := e.do("POST", "/api/v1/sessions", map[string]any{"kind": "serial", "target": "a1", "title": "core"}, web...)
	e.expect(r, 201, "")
	sid := r.m["id"].(string)
	// serial: same adapter returns the same session
	r2 := e.do("POST", "/api/v1/sessions", map[string]any{"kind": "serial", "target": "a1"})
	if r2.m["id"] != sid {
		t.Fatal("serial session not reused")
	}
	for _, body := range []any{
		map[string]any{"kind": "bogus", "target": "a1"},
		map[string]any{"kind": "serial"},
		map[string]any{"kind": "serial", "target": strings.Repeat("t", 300)},
		map[string]any{"kind": "ssh", "target": "p", "title": strings.Repeat("t", 200)},
		map[string]any{"kind": "ssh", "target": "p", "cols": 5000},
		map[string]any{"kind": "ssh", "target": "p", "rows": -1},
	} {
		e.expect(e.do("POST", "/api/v1/sessions", body), 400, "invalid_argument")
	}
	e.fb.Fail = func(m string) error {
		if m == "OpenSession" {
			return contracts.Errf(contracts.ErrNotFound, "adapter not found")
		}
		return nil
	}
	e.expect(e.do("POST", "/api/v1/sessions", map[string]any{"kind": "serial", "target": "nope"}), 404, "not_found")
	e.fb.Fail = nil
	e.expect(e.do("POST", "/api/v1/sessions", map[string]any{"kind": "ssh", "target": "profile-1"}), 201, "")

	r = e.do("GET", "/api/v1/sessions?limit=1", nil)
	if len(r.m["items"].([]any)) != 1 || r.m["next_cursor"] == nil {
		t.Fatalf("%s", r.raw)
	}
	r = e.do("GET", "/api/v1/sessions?limit=1&cursor="+r.m["next_cursor"].(string), nil)
	if len(r.m["items"].([]any)) != 1 || r.m["next_cursor"] != nil {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("GET", "/api/v1/sessions?limit=x", nil), 400, "invalid_argument")
	e.expect(e.do("GET", "/api/v1/sessions/"+sid, nil), 200, "")
	e.expect(e.do("GET", "/api/v1/sessions/none", nil), 404, "not_found")

	// resize
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/resize", map[string]int{"cols": 120, "rows": 40}), 204, "")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/resize", map[string]int{"cols": 0, "rows": 40}), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/resize", map[string]int{"cols": 2000, "rows": 40}), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/resize", nil), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/sessions/none/resize", map[string]int{"cols": 1, "rows": 1}), 404, "not_found")

	// logging
	r = e.do("PUT", "/api/v1/sessions/"+sid+"/logging", map[string]bool{"enabled": true})
	if r.status != 200 || r.m["logging"] != true {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/logging", map[string]any{}), 400, "invalid_argument")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/logging", "x"), 400, "invalid_argument")
	e.expect(e.do("PUT", "/api/v1/sessions/none/logging", map[string]bool{"enabled": true}), 404, "not_found")

	// break
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/break", nil), 204, "")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/break", map[string]string{"duration": "500ms"}), 204, "")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/break", map[string]string{"duration": "30s"}), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/break", "{"), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/sessions/none/break", nil), 404, "not_found")

	// bookmarks
	r = e.do("POST", "/api/v1/sessions/"+sid+"/bookmarks", map[string]string{"comment": "HA failover observed here"}, web...)
	e.expect(r, 201, "")
	if r.m["created_by"] != "WEB" || r.m["session_id"] != sid {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/bookmarks", nil), 201, "")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/bookmarks", map[string]string{"comment": strings.Repeat("c", 1100)}), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/bookmarks", "{"), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/sessions/none/bookmarks", nil), 404, "not_found")
	r = e.do("GET", "/api/v1/sessions/"+sid+"/bookmarks", nil)
	if len(r.m["items"].([]any)) != 2 {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("GET", "/api/v1/sessions/"+sid+"/bookmarks?limit=0", nil), 400, "invalid_argument")

	// input + log download
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/input", map[string]string{"text": "show ver\r"}), 202, "")
	r = e.do("GET", "/api/v1/sessions/"+sid+"/log?format=text&from=2026-01-01T00:00:00Z&to=2026-12-31T00:00:00Z", nil)
	if r.status != 200 || string(r.raw) != "show ver\r" || !strings.Contains(r.hdr.Get("Content-Disposition"), "session-"+sid+".txt") {
		t.Fatalf("log %d %q %v", r.status, r.raw, r.hdr)
	}
	e.expect(e.do("GET", "/api/v1/sessions/"+sid+"/log?format=pdf", nil), 400, "invalid_argument")
	e.expect(e.do("GET", "/api/v1/sessions/"+sid+"/log?from=yesterday", nil), 400, "invalid_argument")
	e.expect(e.do("GET", "/api/v1/sessions/"+sid+"/log?from=2026-02-01T00:00:00Z&to=2026-01-01T00:00:00Z", nil), 400, "invalid_argument")
	e.expect(e.do("GET", "/api/v1/sessions/none/log", nil), 404, "not_found")

	e.expect(e.do("DELETE", "/api/v1/sessions/"+sid, nil), 204, "")
	e.expect(e.do("DELETE", "/api/v1/sessions/"+sid, nil), 404, "not_found")
}

func TestLogExportUnavailable(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.Broker = noLogBroker{d.Broker} })
	sid := e.fb.AddSession(contracts.KindShell, "local")
	e.expect(e.do("GET", "/api/v1/sessions/"+sid+"/log", nil), 503, "unavailable")
}

// noLogBroker hides the fake's ExportLog method.
type noLogBroker struct{ contracts.Broker }

func TestInput(t *testing.T) {
	e := newEnv(t)
	sid := e.fb.AddSession(contracts.KindShell, "local")
	cases := []struct {
		name   string
		body   any
		status int
		code   string
	}{
		{"text", map[string]string{"text": "ls\n"}, 202, ""},
		{"b64", map[string]string{"data_b64": base64.StdEncoding.EncodeToString([]byte{0x03})}, 202, ""},
		{"both", map[string]string{"text": "a", "data_b64": "YQ=="}, 400, "invalid_argument"},
		{"none", map[string]string{}, 400, "invalid_argument"},
		{"bad b64", map[string]string{"data_b64": "***"}, 400, "invalid_argument"},
		{"empty", map[string]string{"text": ""}, 400, "invalid_argument"},
		{"too big", map[string]string{"text": strings.Repeat("x", 70<<10)}, 400, "invalid_argument"},
		{"unknown field", map[string]string{"txt": "a"}, 400, "invalid_argument"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/input", c.body), c.status, c.code)
		})
	}
	e.expect(e.do("POST", "/api/v1/sessions/none/input", map[string]string{"text": "x"}), 404, "not_found")
	// body over the global limit -> 413
	big := `{"text":"` + strings.Repeat("x", 2<<20) + `"}`
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/input", big), 413, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/input", big, HeaderIdempotencyKey, "k-big"), 413, "invalid_argument")

	// TX frames tagged with the principal's source and client id
	sub, _ := e.fb.Attach(context.Background(), sid, contracts.Principal{}, 1, false)
	defer sub.Close()
	f := <-sub.Frames()
	if f.Dir != contracts.DirTX || f.Source != contracts.SourceREST || !strings.HasPrefix(f.Client, "c-") {
		t.Fatalf("%+v", f)
	}
}

func TestTXModeFlow(t *testing.T) {
	e := newEnv(t)
	sid := e.fb.AddSession(contracts.KindShell, "local")
	owner := []string{authz.HeaderClientID, "owner-1"}
	other := []string{authz.HeaderClientID, "other-1"}
	r := e.do("PUT", "/api/v1/sessions/"+sid+"/tx-mode", map[string]string{"mode": "exclusive"}, owner...)
	if r.status != 200 || r.m["tx_mode"] != "exclusive" || r.m["tx_owner"] != "owner-1" {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/input", map[string]string{"text": "x"}, owner...), 202, "")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/input", map[string]string{"text": "x"}, other...), 409, "tx_denied")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/tx-mode", map[string]string{"mode": "readonly"}), 200, "")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/input", map[string]string{"text": "x"}, owner...), 409, "tx_denied")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/tx-mode", map[string]string{"mode": "shared", "owner": "x"}), 400, "invalid_argument")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/tx-mode", map[string]string{"mode": "chaos"}), 400, "invalid_argument")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/tx-mode", "{"), 400, "invalid_argument")
	e.expect(e.do("PUT", "/api/v1/sessions/none/tx-mode", map[string]string{"mode": "shared"}), 404, "not_found")
	r = e.do("PUT", "/api/v1/sessions/"+sid+"/tx-mode", map[string]string{"mode": "exclusive", "owner": "other-1"})
	if r.m["tx_owner"] != "other-1" {
		t.Fatalf("%s", r.raw)
	}
}

func TestValidateTXMode(t *testing.T) {
	p := contracts.Principal{ClientID: "me"}
	cases := []struct {
		mode  contracts.TXMode
		owner string
		p     contracts.Principal
		want  string
		ok    bool
	}{
		{contracts.TXShared, "", p, "", true},
		{contracts.TXReadOnly, "", p, "", true},
		{contracts.TXReadOnly, "x", p, "", false},
		{contracts.TXExclusive, "", p, "me", true},
		{contracts.TXExclusive, "you", p, "you", true},
		{contracts.TXExclusive, "", contracts.Principal{}, "", false},
		{"x", "", p, "", false},
	}
	for _, c := range cases {
		got, err := ValidateTXMode(c.mode, c.owner, c.p)
		if (err == nil) != c.ok || got != c.want {
			t.Errorf("%v: %q %v", c, got, err)
		}
	}
}

func TestConfigLockFlow(t *testing.T) {
	e := newEnv(t)
	sid := e.fb.AddSession(contracts.KindSerial, "a1")
	a := []string{authz.HeaderClientID, "holder-a"}
	b := []string{authz.HeaderClientID, "holder-b"}
	settings := map[string]any{"baud": 115200, "data_bits": 8, "parity": "none", "stop_bits": 1, "flow": "none"}
	lines := map[string]bool{"dtr": true, "rts": false}

	// physical controls need the lock
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/settings", settings, a...), 409, "locked")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/lines", lines, a...), 409, "locked")

	r := e.do("POST", "/api/v1/sessions/"+sid+"/config-lock", map[string]string{"ttl": "45s"}, a...)
	if r.status != 200 || r.m["holder"] != "holder-a" || r.m["ttl"] != "45s" {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/config-lock", nil, b...), 409, "locked")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/config-lock", map[string]string{"ttl": "2h"}, a...), 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/config-lock", map[string]string{"ttl": "x"}, a...), 400, "invalid_argument")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/config-lock", nil, a...), 200, "")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/config-lock", nil, b...), 409, "locked")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/config-lock", "{", a...), 400, "invalid_argument")

	r = e.do("PUT", "/api/v1/sessions/"+sid+"/settings", settings, a...)
	if r.status != 200 || r.m["id"] != sid {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/settings", settings, b...), 409, "locked")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/lines", lines, a...), 204, "")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/lines", map[string]bool{"dtr": true}, a...), 400, "invalid_argument")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/lines", "{", a...), 400, "invalid_argument")
	bad := map[string]any{"baud": 115200, "data_bits": 9, "parity": "none", "stop_bits": 1, "flow": "none"}
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/settings", bad, a...), 400, "invalid_argument")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/settings", "{", a...), 400, "invalid_argument")

	// release by non-holder fails, takeover works, force release works
	e.expect(e.do("DELETE", "/api/v1/sessions/"+sid+"/config-lock", nil, b...), 409, "locked")
	r = e.do("POST", "/api/v1/sessions/"+sid+"/config-lock/force-takeover", nil, b...)
	if r.status != 200 || r.m["holder"] != "holder-b" {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/config-lock/force-takeover", map[string]string{"ttl": "0s"}, b...), 400, "invalid_argument")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/settings", settings, a...), 409, "locked")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/config-lock/force-release", nil, a...), 204, "")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/config-lock/force-release", "{", a...), 400, "invalid_argument")
	e.expect(e.do("DELETE", "/api/v1/sessions/"+sid+"/config-lock", nil, b...), 409, "conflict")
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/config-lock", nil, b...), 200, "")
	e.expect(e.do("DELETE", "/api/v1/sessions/"+sid+"/config-lock", nil, b...), 204, "")
	for _, p := range []string{"config-lock", "config-lock/force-release", "config-lock/force-takeover"} {
		e.expect(e.do("POST", "/api/v1/sessions/none/"+p, nil, a...), 404, "not_found")
	}
}

func TestErrorPassthrough(t *testing.T) {
	codes := []contracts.ErrorCode{contracts.ErrRiskBlocked, contracts.ErrApprovalRequired, contracts.ErrResourceLimit, contracts.ErrUnavailable}
	for _, code := range codes {
		e := newEnv(t)
		sid := e.fb.AddSession(contracts.KindShell, "local")
		e.fb.Fail = func(m string) error {
			if m == "Send" {
				return &contracts.Error{Code: code, Message: "nope", Details: map[string]any{"approval_id": "ap1"}}
			}
			return nil
		}
		r := e.do("POST", "/api/v1/sessions/"+sid+"/input", map[string]string{"text": "reboot"})
		e.expect(r, StatusFor(code), string(code))
		if r.m["error"].(map[string]any)["details"].(map[string]any)["approval_id"] != "ap1" {
			t.Fatalf("details lost: %s", r.raw)
		}
	}
	// broker failure on list/get after mutation
	e := newEnv(t)
	sid := e.fb.AddSession(contracts.KindShell, "local")
	e.fb.Fail = func(m string) error {
		if m == "ListSessions" || m == "GetSession" {
			return errors.New("boom")
		}
		return nil
	}
	e.expect(e.do("GET", "/api/v1/sessions", nil), 500, "internal")
	e.expect(e.do("PUT", "/api/v1/sessions/"+sid+"/logging", map[string]bool{"enabled": true}), 500, "internal")
}

func TestAuthzCalledEverywhere(t *testing.T) {
	var mu sync.Mutex
	actions := map[string]bool{}
	e := newEnv(t, func(d *Deps) {
		d.Authz = authz.Func(func(p contracts.Principal, action, resource string) error {
			mu.Lock()
			actions[action] = true
			mu.Unlock()
			if strings.HasPrefix(resource, "session:deny") {
				return contracts.Errf(contracts.ErrForbidden, "denied")
			}
			if action == "events.list" {
				return errors.New("plain error")
			}
			return nil
		})
	})
	e.expect(e.do("GET", "/api/v1/sessions/deny-1", nil), 403, "forbidden")
	e.expect(e.do("GET", "/api/v1/events", nil), 403, "forbidden")
	// Every route must reach the authz hook: walk all routes in the spec.
	for _, rt := range routeList(t) {
		path := strings.ReplaceAll(rt.path, "{id}", "deny-x")
		e.do(rt.method, "/api/v1"+path, nil)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(actions) < 39 {
		t.Fatalf("authz called for only %d actions: %v", len(actions), actions)
	}
}

type route struct{ method, path string }

// routeList extracts method+path pairs from the embedded OpenAPI doc.
func routeList(t *testing.T) []route {
	t.Helper()
	var out []route
	pathRe := regexp.MustCompile(`^  (/[^:]*):\s*$`)
	methRe := regexp.MustCompile(`^    (get|post|put|patch|delete):`)
	var cur string
	sc := bufio.NewScanner(bytes.NewReader(OpenAPI()))
	for sc.Scan() {
		if m := pathRe.FindStringSubmatch(sc.Text()); m != nil {
			cur = m[1]
		} else if m := methRe.FindStringSubmatch(sc.Text()); m != nil && cur != "" {
			out = append(out, route{strings.ToUpper(m[1]), cur})
		}
	}
	return out
}

// Every route in the OpenAPI document is served (not the catch-all 404),
// and every served route is documented.
func TestOpenAPICoversRoutes(t *testing.T) {
	e := newEnv(t)
	routes := routeList(t)
	if len(routes) < 40 {
		t.Fatalf("only %d routes parsed", len(routes))
	}
	documented := map[string]bool{}
	for _, rt := range routes {
		documented[rt.method+" "+rt.path] = true
		if rt.path == "/sessions/{id}/stream" || strings.HasPrefix(rt.path, "/auth/") {
			continue // served by the ws / auth packages
		}
		r := e.do(rt.method, "/api/v1"+strings.ReplaceAll(rt.path, "{id}", "zz"), nil)
		if r.status == 404 && strings.Contains(string(r.raw), "no such endpoint") {
			t.Errorf("documented but not served: %s %s", rt.method, rt.path)
		}
	}
	src, _ := readRoutes()
	for _, s := range src {
		if !documented[s] {
			t.Errorf("served but not documented: %s", s)
		}
	}
}

// readRoutes lists the patterns registered in routes() by re-parsing api.go.
func readRoutes() ([]string, error) {
	b, err := readFile("api.go")
	if err != nil {
		return nil, err
	}
	re := regexp.MustCompile(`h\("(GET|POST|PUT|PATCH|DELETE) /api/v1([^"]+)"`)
	var out []string
	for _, m := range re.FindAllStringSubmatch(string(b), -1) {
		out = append(out, m[1]+" "+m[2])
	}
	return out, nil
}

func TestEvents(t *testing.T) {
	e := newEnv(t)
	repo := e.api.Deps().Events
	for i := 0; i < 5; i++ {
		cat := "audit"
		if i%2 == 1 {
			cat = "usb"
		}
		if _, err := repo.AppendEvent(context.Background(), contracts.Event{Category: cat, Type: "t", Message: "m"}); err != nil {
			t.Fatal(err)
		}
	}
	r := e.do("GET", "/api/v1/events?limit=2", nil)
	if len(r.m["items"].([]any)) != 2 || r.m["next_cursor"] == nil {
		t.Fatalf("%s", r.raw)
	}
	r = e.do("GET", "/api/v1/events?since="+r.m["next_cursor"].(string), nil)
	if len(r.m["items"].([]any)) != 3 {
		t.Fatalf("%s", r.raw)
	}
	r = e.do("GET", "/api/v1/events?category=usb", nil)
	if len(r.m["items"].([]any)) != 2 {
		t.Fatalf("%s", r.raw)
	}
	e.expect(e.do("GET", "/api/v1/events?limit=0", nil), 400, "invalid_argument")
}

func TestOutputLongPoll(t *testing.T) {
	e := newEnv(t)
	sid := e.fb.AddSession(contracts.KindShell, "local")
	_ = e.fb.EmitRX(sid, "line1\r\n")
	_ = e.fb.EmitRX(sid, "line2\r\n")

	// history from seq 0+ via from_seq=... first frame has seq 1; from_seq is exclusive
	r := e.do("GET", "/api/v1/sessions/"+sid+"/output?from_seq=1", nil)
	e.expect(r, 200, "")
	frames := r.m["frames"].([]any)
	if len(frames) != 1 || r.m["next_seq"] != float64(2) {
		t.Fatalf("%s", r.raw)
	}

	// live tail with no data anchors next_seq at the head
	r = e.do("GET", "/api/v1/sessions/"+sid+"/output", nil)
	if len(r.m["frames"].([]any)) != 0 || r.m["next_seq"] != float64(2) {
		t.Fatalf("%s", r.raw)
	}

	// long-poll: data arriving during the wait is returned promptly
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = e.fb.EmitRX(sid, "late")
	}()
	start := time.Now()
	r = e.do("GET", "/api/v1/sessions/"+sid+"/output?from_seq=2&wait=5s", nil)
	if time.Since(start) > 3*time.Second {
		t.Fatal("long-poll did not return early")
	}
	frames = r.m["frames"].([]any)
	if len(frames) != 1 || r.m["next_seq"] != float64(3) {
		t.Fatalf("%s", r.raw)
	}
	d, _ := base64.StdEncoding.DecodeString(frames[0].(map[string]any)["data"].(string))
	if string(d) != "late" {
		t.Fatalf("data %q", d)
	}

	// wait expiry returns empty with unchanged cursor
	r = e.do("GET", "/api/v1/sessions/"+sid+"/output?from_seq=3&wait=150", nil)
	if len(r.m["frames"].([]any)) != 0 || r.m["next_seq"] != float64(3) {
		t.Fatalf("%s", r.raw)
	}

	// max_bytes splits a burst; the cursor resumes without loss
	for i := 0; i < 5; i++ {
		_ = e.fb.EmitRX(sid, "0123456789")
	}
	r = e.do("GET", "/api/v1/sessions/"+sid+"/output?from_seq=3&max_bytes=25", nil)
	if n := len(r.m["frames"].([]any)); n != 2 || r.m["next_seq"] != float64(5) {
		t.Fatalf("%s", r.raw)
	}
	r = e.do("GET", "/api/v1/sessions/"+sid+"/output?from_seq=5&max_bytes=1000", nil)
	if n := len(r.m["frames"].([]any)); n != 3 || r.m["next_seq"] != float64(8) {
		t.Fatalf("%s", r.raw)
	}
	// a single frame larger than max_bytes is still returned
	r = e.do("GET", "/api/v1/sessions/"+sid+"/output?from_seq=7&max_bytes=3", nil)
	if n := len(r.m["frames"].([]any)); n != 1 {
		t.Fatalf("%s", r.raw)
	}

	for _, q := range []string{"from_seq=-1", "wait=forever", "wait=2m", "max_bytes=0", "max_bytes=99999999"} {
		e.expect(e.do("GET", "/api/v1/sessions/"+sid+"/output?"+q, nil), 400, "invalid_argument")
	}
	e.expect(e.do("GET", "/api/v1/sessions/none/output", nil), 404, "not_found")
}

func TestOutputGapReported(t *testing.T) {
	e := newEnv(t)
	e.fb.RingSize = 3
	sid := e.fb.AddSession(contracts.KindShell, "local")
	for i := 0; i < 10; i++ {
		_ = e.fb.EmitRX(sid, "x")
	}
	r := e.do("GET", "/api/v1/sessions/"+sid+"/output?from_seq=1", nil)
	if r.m["gaps"] != float64(6) {
		t.Fatalf("%s", r.raw)
	}
}

func TestCollectOutputContextCancel(t *testing.T) {
	fb := apitest.NewFakeBroker()
	sid := fb.AddSession(contracts.KindShell, "local")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := CollectOutput(ctx, fb, sid, contracts.Principal{}, 0, 5*time.Second, 100); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
	// subscription closed by broker ends collection
	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = fb.CloseSession(context.Background(), sid, contracts.Principal{})
	}()
	out, err := CollectOutput(context.Background(), fb, sid, contracts.Principal{}, 0, 5*time.Second, 100)
	if err != nil || len(out.Frames) != 1 || out.Frames[0].Event.Type != contracts.EvClosed {
		t.Fatalf("%v %+v", err, out)
	}
}

func TestIdempotency(t *testing.T) {
	e := newEnv(t)
	k := []string{HeaderIdempotencyKey, "key-1"}
	r1 := e.do("POST", "/api/v1/devices", map[string]any{"name": "FGT-1"}, k...)
	e.expect(r1, 201, "")
	r2 := e.do("POST", "/api/v1/devices", map[string]any{"name": "FGT-1"}, k...)
	if r2.status != 201 || r2.m["id"] != r1.m["id"] || r2.hdr.Get("Idempotent-Replayed") != "true" {
		t.Fatalf("replay: %d %s", r2.status, r2.raw)
	}
	e.expect(e.do("POST", "/api/v1/devices", map[string]any{"name": "FGT-2"}, k...), 409, "conflict")
	// same key on another path is independent
	e.expect(e.do("POST", "/api/v1/groups", map[string]any{"name": "G"}, k...), 201, "")
	// 4xx responses are cached too
	r := e.do("POST", "/api/v1/devices", map[string]any{"name": ""}, HeaderIdempotencyKey, "key-2")
	e.expect(r, 400, "invalid_argument")
	e.expect(e.do("POST", "/api/v1/devices", map[string]any{"name": ""}, HeaderIdempotencyKey, "key-2"), 400, "invalid_argument")
	// too long key
	e.expect(e.do("POST", "/api/v1/devices", map[string]any{"name": "x"}, HeaderIdempotencyKey, strings.Repeat("k", 300)), 400, "invalid_argument")
	r = e.do("GET", "/api/v1/devices", nil)
	if len(r.m["items"].([]any)) != 1 {
		t.Fatalf("duplicate created: %s", r.raw)
	}
}

func TestIdempotencyCacheUnit(t *testing.T) {
	c := NewIdempotencyCache(2, time.Minute)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }
	h1 := [32]byte{1}
	if _, run, err := c.begin("a", h1); !run || err != nil {
		t.Fatal("first begin")
	}
	if _, _, err := c.begin("a", h1); err == nil || !strings.Contains(err.Message, "in progress") {
		t.Fatalf("in-flight: %v", err)
	}
	c.finish("a", true, 201, "application/json", []byte("{}"))
	if e, run, err := c.begin("a", h1); run || err != nil || e.status != 201 {
		t.Fatal("replay")
	}
	if _, _, err := c.begin("a", [32]byte{2}); err == nil {
		t.Fatal("hash mismatch accepted")
	}
	// LRU eviction bound
	c.begin("b", h1)
	c.finish("b", true, 200, "", nil)
	c.begin("c", h1)
	if c.Len() != 2 {
		t.Fatalf("len %d", c.Len())
	}
	// TTL expiry
	now = now.Add(2 * time.Minute)
	if _, run, _ := c.begin("b", [32]byte{9}); !run {
		t.Fatal("expired entry not dropped")
	}
	// finish(cache=false) forgets; finishing unknown key is a no-op
	c.finish("b", false, 0, "", nil)
	c.finish("zzz", true, 200, "", nil)
	if _, run, _ := c.begin("b", h1); !run {
		t.Fatal("forgotten key not rerun")
	}
	d := NewIdempotencyCache(0, 0)
	if d.max != 1024 || d.ttl != 24*time.Hour {
		t.Fatal("defaults")
	}
}

func TestIdempotency5xxNotCached(t *testing.T) {
	e := newEnv(t)
	sid := e.fb.AddSession(contracts.KindShell, "local")
	fail := true
	e.fb.Fail = func(m string) error {
		if m == "Send" && fail {
			return errors.New("boom")
		}
		return nil
	}
	k := []string{HeaderIdempotencyKey, "k5"}
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/input", map[string]string{"text": "a"}, k...), 500, "internal")
	fail = false
	e.expect(e.do("POST", "/api/v1/sessions/"+sid+"/input", map[string]string{"text": "a"}, k...), 202, "")
}

func TestCaptureWriterOverflow(t *testing.T) {
	rec := httptest.NewRecorder()
	cw := &captureWriter{ResponseWriter: rec, max: 4}
	_, _ = cw.Write([]byte("abc"))
	_, _ = cw.Write([]byte("def"))
	if !cw.overflow || cw.status != 200 || rec.Body.String() != "abcdef" {
		t.Fatalf("%+v %q", cw, rec.Body.String())
	}
	cw.WriteHeader(500) // ignored after first status
	if cw.status != 200 {
		t.Fatal("status overwritten")
	}
}

func TestNewPanicsWithoutBroker(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("no panic")
		}
	}()
	New(Deps{})
}

func TestCursorAndBool(t *testing.T) {
	c := encodeCursor("01ABC")
	if id, err := decodeCursor(c); err != nil || id != "01ABC" {
		t.Fatal(id, err)
	}
	for _, s := range []string{"1", "true", "YES"} {
		if b, err := parseBool(s); err != nil || !b {
			t.Fatal(s)
		}
	}
	for _, s := range []string{"0", "false", "no"} {
		if b, err := parseBool(s); err != nil || b {
			t.Fatal(s)
		}
	}
	if _, err := parseBool("x"); err == nil {
		t.Fatal("x")
	}
	if sanitizeFilename("a/b c") != "a_b_c" {
		t.Fatal("sanitize")
	}
}

func TestDecodeInputAndBreak(t *testing.T) {
	s := "hi"
	if b, err := DecodeInput(InputBody{Text: &s}, 10); err != nil || string(b) != "hi" {
		t.Fatal(err)
	}
	if d, err := BreakDuration(nil); err != nil || d != 250*time.Millisecond {
		t.Fatal(d, err)
	}
	zero := contracts.Duration(0)
	if _, err := BreakDuration(&zero); err == nil {
		t.Fatal("0 accepted")
	}
}

func TestValidateSettings(t *testing.T) {
	ok := contracts.DefaultSerialSettings()
	cases := []struct {
		name  string
		mod   func(*contracts.SerialSettings)
		field string
	}{
		{"ok", func(*contracts.SerialSettings) {}, ""},
		{"1.5 stop", func(s *contracts.SerialSettings) { s.StopBits = 1.5 }, ""},
		{"baud low", func(s *contracts.SerialSettings) { s.Baud = 10 }, "baud"},
		{"baud high", func(s *contracts.SerialSettings) { s.Baud = 5000000 }, "baud"},
		{"bits", func(s *contracts.SerialSettings) { s.DataBits = 4 }, "data_bits"},
		{"parity", func(s *contracts.SerialSettings) { s.Parity = "x" }, "parity"},
		{"stop", func(s *contracts.SerialSettings) { s.StopBits = 3 }, "stop_bits"},
		{"flow", func(s *contracts.SerialSettings) { s.Flow = "x" }, "flow"},
	}
	for _, c := range cases {
		s := ok
		c.mod(&s)
		err := ValidateSettings(s)
		if (c.field == "") != (err == nil) || (err != nil && err.Details["field"] != c.field) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestNewID(t *testing.T) {
	seen := map[string]bool{}
	prev := ""
	at := time.Unix(1700000000, 0)
	for i := 0; i < 1000; i++ {
		id := newIDAt(at) // same millisecond: must still increase
		if len(id) != 26 || id <= prev || seen[id] {
			t.Fatalf("id %q after %q", id, prev)
		}
		seen[id] = true
		prev = id
	}
	if NewID() <= prev {
		t.Fatal("later id not greater")
	}
}
