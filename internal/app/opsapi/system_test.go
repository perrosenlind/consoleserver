package opsapi

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestServices(t *testing.T) {
	e := newEnv(t)
	f := false
	e.sys.svcs = []agentclient.ServiceState{
		{Name: "csd-recovery", State: "inactive", Restartable: &f},
		{Name: "csd-agent", Unit: "csd-agent.service", ActiveState: "active", SubState: "running", Restarts: 1, Since: "2026-11-27T00:00:00Z"},
	}
	w := e.do("GET", "/api/v1/system/services", nil, withHeader("X-Request-Id", "req-1"), asSource(contracts.SourceWeb))
	var page struct {
		Items []map[string]any `json:"items"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Items) != 2 {
		t.Fatal(w.Code, w.Body.String())
	}
	if page.Items[0]["name"] != "csd-agent" || page.Items[0]["active_state"] != "active" || page.Items[0]["sub_state"] != "running" ||
		page.Items[0]["restarts"] != float64(1) || page.Items[1]["restartable"] != false {
		t.Fatalf("%v", page.Items)
	}
	cc, ok := agentclient.CallFrom(e.sys.ctxs[0])
	if !ok || cc.RequestID != "req-1" || cc.Principal == nil || cc.Principal.Name != "tester" {
		t.Fatalf("call context %+v", cc)
	}
	wantErr(t, e.do("GET", "/api/v1/system/services?limit=x", nil), 400, contracts.ErrInvalid)
}

func TestAgentErrors(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		status int
		code   contracts.ErrorCode
		comp   bool
	}{
		{"unreachable", &contracts.Error{Code: contracts.ErrUnavailable, Message: "agent unreachable", Details: map[string]any{"reason": "agent unreachable", "component": "x"}}, 503, contracts.ErrUnavailable, true},
		{"unavailable no details", contracts.Errf(contracts.ErrUnavailable, "down"), 503, contracts.ErrUnavailable, true},
		{"route missing", &contracts.Error{Code: contracts.ErrNotFound, Details: map[string]any{"reason": agentclient.ReasonEndpointMissing}}, 503, contracts.ErrUnavailable, true},
		{"busy", &contracts.Error{Code: contracts.ErrConflict, Message: "busy", Details: map[string]any{"active": []string{"update"}}}, 409, contracts.ErrConflict, false},
		{"unknown unit", contracts.Errf(contracts.ErrNotFound, "no such unit"), 404, contracts.ErrNotFound, false},
		{"plain error", errBoom, 500, contracts.ErrInternal, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.sys.err = tc.err
			calls := []*httptest.ResponseRecorder{
				e.do("GET", "/api/v1/system/services", nil),
				e.do("POST", "/api/v1/system/services/csd-app/restart", map[string]any{"confirm": true}),
				e.do("POST", "/api/v1/system/reboot", map[string]any{"confirm": true, "reason": "r"}),
				e.do("POST", "/api/v1/system/shutdown", map[string]any{"confirm": true, "reason": "r"}),
			}
			for _, w := range calls {
				ce := wantErr(t, w, tc.status, tc.code)
				if tc.comp && ce.Details["component"] != "agent" {
					t.Fatalf("component %v", ce.Details)
				}
			}
		})
	}
}

func TestRestartService(t *testing.T) {
	e := newEnv(t)
	w := e.do("POST", "/api/v1/system/services/csd-broker/restart", map[string]any{"confirm": true})
	if w.Code != http.StatusAccepted || len(e.sys.restarts) != 1 || e.sys.restarts[0] != "csd-broker" {
		t.Fatal(w.Code, w.Body.String(), e.sys.restarts)
	}
	wantErr(t, e.do("POST", "/api/v1/system/services/csd-broker/restart", map[string]any{"confirm": false}), 400, contracts.ErrInvalid)
	wantErr(t, e.do("POST", "/api/v1/system/services/csd-broker/restart", nil), 400, contracts.ErrInvalid)
	wantErr(t, e.do("POST", "/api/v1/system/services/csd-broker/restart", `{"confirm":true,"x":1}`), 400, contracts.ErrInvalid)
	wantErr(t, e.do("POST", "/api/v1/system/services/Bad%20Name/restart", map[string]any{"confirm": true}), 400, contracts.ErrInvalid)
	if len(e.sys.restarts) != 1 {
		t.Fatal("invalid requests reached the agent")
	}
}

func TestPower(t *testing.T) {
	e := newEnv(t)
	for _, a := range []string{"reboot", "shutdown"} {
		w := e.do("POST", "/api/v1/system/"+a, map[string]any{"confirm": true, "reason": "  kernel update "})
		if w.Code != http.StatusAccepted || !strings.Contains(w.Body.String(), a) {
			t.Fatal(a, w.Code, w.Body.String())
		}
		bad := []string{
			`{"reason":"x"}`,
			`{"reason":"x","confirm":false}`,
			`{"confirm":true}`,
			`{"confirm":true,"reason":"   "}`,
			`{"confirm":true,"reason":"a\nb"}`,
			`{"confirm":true,"reason":"` + strings.Repeat("x", MaxReason+1) + `"}`,
			`{"confirm":true,"reason":"x","force":true}`,
			``,
		}
		for _, b := range bad {
			wantErr(t, e.do("POST", "/api/v1/system/"+a, b), 400, contracts.ErrInvalid)
		}
	}
	if len(e.sys.power) != 2 || e.sys.power[0] != "reboot:kernel update" || e.sys.power[1] != "shutdown:kernel update" {
		t.Fatal(e.sys.power)
	}
}

// End to end against agentclient with an httptest agent.
func TestSystemViaAgentClient(t *testing.T) {
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case agentclient.PathSystemServices:
			_, _ = io.WriteString(w, `[{"name":"csd-app","unit":"csd-app.service","active_state":"active","restarts":0}]`)
		case agentclient.PathSystemReboot:
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r) // shutdown and restart not built in this agent
		}
	}))
	defer agent.Close()
	c, err := agentclient.New(agent.URL, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(d *Deps) { d.System = c })
	if w := e.do("GET", "/api/v1/system/services", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "csd-app.service") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := e.do("POST", "/api/v1/system/reboot", map[string]any{"confirm": true, "reason": "r"}); w.Code != http.StatusAccepted {
		t.Fatal(w.Code, w.Body.String())
	}
	ce := wantErr(t, e.do("POST", "/api/v1/system/shutdown", map[string]any{"confirm": true, "reason": "r"}), 503, contracts.ErrUnavailable)
	if ce.Details["component"] != "agent" {
		t.Fatal(ce)
	}
	agent.Close()
	ce = wantErr(t, e.do("GET", "/api/v1/system/services", nil), 503, contracts.ErrUnavailable)
	if ce.Details["component"] != "agent" {
		t.Fatal(ce)
	}
}
