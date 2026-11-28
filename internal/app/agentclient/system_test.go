package agentclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/health"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// The method value must be usable as a health.AgentHealthFunc / source.
var (
	_ health.AgentHealthSource = (*Client)(nil)
	_                          = health.AgentHealthFunc((*Client)(nil).HealthSystem)
)

func TestSystemAPI(t *testing.T) {
	var lastBody map[string]any
	var lastPath string
	servicesBody := `[{"name":"csd-app","unit":"csd-app.service","active_state":"active","restarts":2,"restartable":true}]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastPath = r.URL.EscapedPath()
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			lastBody = nil
			_ = json.Unmarshal(b, &lastBody)
		}
		switch {
		case r.URL.Path == PathHealthSystem:
			_, _ = io.WriteString(w, `{"cpu_percent":12.5,"mem_total_bytes":1000,"conditions":{"temp_high":true}}`)
		case r.URL.Path == PathSystemServices:
			_, _ = io.WriteString(w, servicesBody)
		case r.URL.Path == PathSystemServices+"/csd-app/restart":
			w.WriteHeader(http.StatusAccepted)
		case r.URL.Path == PathSystemServices+"/bad unit/restart":
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": contracts.Errf(contracts.ErrNotFound, "no such unit")})
		case r.URL.Path == PathSystemReboot, r.URL.Path == PathSystemShutdown:
			w.WriteHeader(http.StatusAccepted)
			_, _ = io.WriteString(w, `{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	c, err := New(srv.URL, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	s, err := c.HealthSystem(ctx)
	if err != nil || s.CPUPercent != 12.5 || !s.Conditions["temp_high"] {
		t.Fatalf("health system %+v %v", s, err)
	}
	if s2, err := c.SystemHealth(ctx); err != nil || s2.MemTotalBytes != 1000 {
		t.Fatalf("system health %+v %v", s2, err)
	}

	svcs, err := c.SystemServices(ctx)
	if err != nil || len(svcs) != 1 || svcs[0].Unit != "csd-app.service" || svcs[0].Restarts != 2 || svcs[0].Restartable == nil || !*svcs[0].Restartable {
		t.Fatalf("services %+v %v", svcs, err)
	}
	servicesBody = `{"items":[{"name":"a"},{"name":"b"}]}`
	if svcs, err = c.SystemServices(ctx); err != nil || len(svcs) != 2 {
		t.Fatalf("page services %+v %v", svcs, err)
	}
	servicesBody = `"nope"`
	if _, err = c.SystemServices(ctx); err == nil {
		t.Fatal("bad body accepted")
	}
	big := make([]ServiceState, MaxServices+5)
	for i := range big {
		big[i].Name = "x"
	}
	b, _ := json.Marshal(big)
	servicesBody = string(b)
	if svcs, err = c.SystemServices(ctx); err != nil || len(svcs) != MaxServices {
		t.Fatalf("bounded %d %v", len(svcs), err)
	}

	if err := c.RestartService(ctx, "csd-app"); err != nil || lastPath != PathSystemServices+"/csd-app/restart" {
		t.Fatalf("restart %v %s", err, lastPath)
	}
	err = c.RestartService(ctx, "bad unit")
	if lastPath != PathSystemServices+"/bad%20unit/restart" {
		t.Fatalf("escaped path %s", lastPath)
	}
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrNotFound || IsEndpointMissing(err) {
		t.Fatalf("enveloped 404 %v", err)
	}
	if err := c.Reboot(ctx, "kernel update"); err != nil || lastBody["reason"] != "kernel update" || lastPath != PathSystemReboot {
		t.Fatalf("reboot %v %v", err, lastBody)
	}
	if err := c.Shutdown(ctx, "move"); err != nil || lastBody["reason"] != "move" || lastPath != PathSystemShutdown {
		t.Fatalf("shutdown %v %v", err, lastBody)
	}
	// Route missing on the agent: plain 404.
	err = c.do(ctx, c.hc, http.MethodGet, "/agent/v1/system/missing", nil, nil, nil)
	if !IsEndpointMissing(err) {
		t.Fatalf("plain 404 not flagged: %v", err)
	}
}

func TestIsEndpointMissing(t *testing.T) {
	tests := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("x"), false},
		{contracts.Errf(contracts.ErrNotFound, "x"), false},
		{&contracts.Error{Code: contracts.ErrInvalid, Details: map[string]any{"reason": ReasonEndpointMissing}}, false},
		{&contracts.Error{Code: contracts.ErrNotFound, Details: map[string]any{"reason": ReasonEndpointMissing}}, true},
	}
	for i, tc := range tests {
		if got := IsEndpointMissing(tc.err); got != tc.want {
			t.Errorf("%d: got %v", i, got)
		}
	}
}

func TestSystemUnreachable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	c, _ := New(url, nil, nil)
	_, err := c.SystemServices(context.Background())
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrUnavailable || ce.Details["component"] != "agent" {
		t.Fatalf("unreachable %v", err)
	}
}
