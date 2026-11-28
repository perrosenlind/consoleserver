package opsapi

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/diag"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func mkdir(p string) error { return os.MkdirAll(p, 0o750) }

func TestNew(t *testing.T) {
	red, err := diag.NewRuleRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := diag.New(diag.Config{Redactor: red})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(Deps{Diag: b}); err == nil {
		t.Fatal("missing BundleDir accepted")
	}
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(Deps{Diag: b, BundleDir: filepath.Join(f, "sub")}); err == nil {
		t.Fatal("bad BundleDir accepted")
	}
	h, err := New(Deps{})
	if err != nil || h.d.MaxUpload != DefaultMaxUpload || h.d.MaxExport != DefaultMaxExport || h.d.TempDir == "" || h.log == nil || h.now == nil {
		t.Fatalf("defaults %+v %v", h, err)
	}
}

func TestUnconfigured(t *testing.T) {
	h, err := New(Deps{})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	h.Register(mux)
	e := &env{t: t, srv: mux}
	tests := []struct {
		method, path, component string
		body                    any
	}{
		{"GET", "/api/v1/backup/sections", "backup", nil},
		{"POST", "/api/v1/backup/export", "backup", map[string]any{}},
		{"POST", "/api/v1/backup/import", "backup", nil},
		{"POST", "/api/v1/diagnostics/bundles", "diagnostics", map[string]any{}},
		{"GET", "/api/v1/diagnostics/bundles/diag-20261128T090000Z-0000abcd/download", "diagnostics", nil},
		{"GET", "/api/v1/system/services", "agent", nil},
		{"POST", "/api/v1/system/services/csd-app/restart", "agent", map[string]any{"confirm": true}},
		{"POST", "/api/v1/system/reboot", "agent", map[string]any{"confirm": true, "reason": "x"}},
		{"POST", "/api/v1/system/shutdown", "agent", map[string]any{"confirm": true, "reason": "x"}},
	}
	for _, tc := range tests {
		w := e.do(tc.method, tc.path, tc.body)
		ce := wantErr(t, w, http.StatusServiceUnavailable, contracts.ErrUnavailable)
		if ce.Details["component"] != tc.component {
			t.Errorf("%s %s: component %v", tc.method, tc.path, ce.Details["component"])
		}
	}
	// Sources work without any provider.
	w := e.do("GET", "/api/v1/diagnostics/sources", nil)
	if w.Code != 200 || w.Body.String() == "" {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestAuthzAndMCP(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.Authz = denyAll{} })
	routes := []struct{ method, path string }{
		{"GET", "/api/v1/backup/sections"},
		{"POST", "/api/v1/backup/export"},
		{"POST", "/api/v1/backup/import"},
		{"GET", "/api/v1/diagnostics/sources"},
		{"POST", "/api/v1/diagnostics/bundles"},
		{"GET", "/api/v1/diagnostics/bundles/x/download"},
		{"GET", "/api/v1/system/services"},
		{"POST", "/api/v1/system/services/csd-app/restart"},
		{"POST", "/api/v1/system/reboot"},
		{"POST", "/api/v1/system/shutdown"},
	}
	for _, rt := range routes {
		wantErr(t, e.do(rt.method, rt.path, "{}"), http.StatusForbidden, contracts.ErrForbidden)
	}
	e2 := newEnv(t)
	mcpRefused := []struct{ method, path string }{
		{"POST", "/api/v1/backup/export"},
		{"POST", "/api/v1/backup/import"},
		{"POST", "/api/v1/diagnostics/bundles"},
		{"GET", "/api/v1/diagnostics/bundles/x/download"},
		{"POST", "/api/v1/system/services/csd-app/restart"},
		{"POST", "/api/v1/system/reboot"},
		{"POST", "/api/v1/system/shutdown"},
	}
	for _, rt := range mcpRefused {
		ce := wantErr(t, e2.do(rt.method, rt.path, `{"confirm":true,"reason":"x"}`, asSource(contracts.SourceMCP)), http.StatusForbidden, contracts.ErrForbidden)
		if ce.Details["reason"] != "mcp_forbidden" {
			t.Errorf("%s %s: %v", rt.method, rt.path, ce.Details)
		}
	}
	if len(e2.sys.power) != 0 || len(e2.sys.restarts) != 0 {
		t.Fatal("MCP reached the agent")
	}
}

func TestBoolParam(t *testing.T) {
	for v, want := range map[string]bool{"": true, "1": true, "true": true, "0": false, "false": false} {
		r, _ := http.NewRequest("GET", "/x?b="+v, nil)
		got, err := boolParam(r, "b", true)
		if err != nil || got != want {
			t.Errorf("%q: %v %v", v, got, err)
		}
	}
	r, _ := http.NewRequest("GET", "/x?b=yes", nil)
	if _, err := boolParam(r, "b", false); err == nil {
		t.Fatal("yes accepted")
	}
}

func TestAcquireBusy(t *testing.T) {
	e := newEnv(t)
	e.h.backSem <- struct{}{}
	w := e.do("POST", "/api/v1/backup/export", map[string]any{})
	wantErr(t, w, http.StatusTooManyRequests, contracts.ErrResourceLimit)
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	wantErr(t, e.upload("/api/v1/backup/import", [][2]string{{"file", "x"}}), http.StatusTooManyRequests, contracts.ErrResourceLimit)
	<-e.h.backSem
	e.h.diagSem <- struct{}{}
	wantErr(t, e.do("POST", "/api/v1/diagnostics/bundles", map[string]any{"from": t0.Add(-1e9), "to": t0}), http.StatusTooManyRequests, contracts.ErrResourceLimit)
}
