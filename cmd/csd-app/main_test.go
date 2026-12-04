package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/apitest"
	"github.com/perrosenlind/consoleserver/internal/app/server"
	brokerapi "github.com/perrosenlind/consoleserver/internal/broker/api"
	"github.com/perrosenlind/consoleserver/internal/config"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
	"github.com/perrosenlind/consoleserver/internal/obs"
	"github.com/perrosenlind/consoleserver/internal/pki"
)

func TestParseFlags(t *testing.T) {
	o, err := parseFlags([]string{"--config", "/x.yaml", "--listen", "127.0.0.1:1,tls=plain", "--allow-wildcard", "--healthcheck"}, io.Discard)
	if err != nil || o.configPath != "/x.yaml" || len(o.listens) != 1 || !o.allowWildcard || !o.healthcheck {
		t.Fatal(o, err)
	}
	if _, err := parseFlags([]string{"extra"}, io.Discard); err == nil {
		t.Fatal("extra args")
	}
	if _, err := parseFlags([]string{"--nope"}, io.Discard); err == nil {
		t.Fatal("unknown flag")
	}
	if _, err := parseFlags([]string{"-h"}, io.Discard); !errors.Is(err, flag.ErrHelp) {
		t.Fatal(err)
	}
}

func TestVersion(t *testing.T) {
	var out bytes.Buffer
	if err := run(context.Background(), []string{"--version"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	if out.String() != "csd-app "+obs.Version+"\n" {
		t.Fatalf("%q", out.String())
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// env is a full csd-app process environment: temp state dir with an
// internal CA, a fake broker (apitest.FakeBroker behind the real broker
// HTTP API) and a fake host agent, both over mTLS.
type env struct {
	t         *testing.T
	state     string
	cfgPath   string
	addr      string
	fb        *apitest.FakeBroker
	reloads   atomic.Int32
	agentMu   sync.Mutex
	agentHits []string
	stderr    *syncBuf
	token     string // admin API token (after login)
}

// login creates an admin with the CLI, logs in with a password (session
// cookie) and mints an API token that e.do then sends as a bearer token.
func (e *env) login() {
	e.t.Helper()
	userStdin = strings.NewReader("itest-password-1\n")
	defer func() { userStdin = os.Stdin }()
	var out bytes.Buffer
	if err := run(context.Background(), []string{"--config", e.cfgPath, "user", "add", "itest", "--role", "admin", "--password-stdin"}, &out, io.Discard); err != nil {
		e.t.Fatal(err)
	}
	r := e.do("POST", "/api/v1/auth/login", map[string]any{"username": "itest", "password": "itest-password-1"})
	if r.status != 200 {
		e.t.Fatalf("login %d %s", r.status, r.body)
	}
	var cookie string
	for _, c := range (&http.Response{Header: r.hdr}).Cookies() {
		if c.Name == "csd_session" {
			cookie = c.Value
		}
	}
	if cookie == "" {
		e.t.Fatal("no session cookie")
	}
	r = e.do("POST", "/api/v1/auth/me/tokens", map[string]any{"name": "itest"}, "Cookie", "csd_session="+cookie)
	if r.status != 201 {
		e.t.Fatalf("token %d %s", r.status, r.body)
	}
	e.token, _ = r.json(e.t)["token"].(string)
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, state: t.TempDir(), fb: apitest.NewFakeBroker(), stderr: &syncBuf{}}
	ca, err := pki.InitCA(e.state, pki.CAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{pki.IdentityApp, pki.IdentityBroker, pki.IdentityAgent} {
		if _, err := ca.IssueToDisk(c, pki.IssueOptions{IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ca.WriteCRL(); err != nil {
		t.Fatal(err)
	}
	rot := func(c string) *pki.Rotator {
		r, err := pki.NewRotator(pki.RotatorOptions{StateDir: e.state, Component: c})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	// Fake broker: the real broker HTTP API over the in-memory broker, plus
	// the policy reload endpoint, served with the broker identity.
	bsrv := brokerapi.New(e.fb, brokerapi.Options{})
	bmux := http.NewServeMux()
	bmux.HandleFunc("POST /broker/v1/policy/reload", func(w http.ResponseWriter, _ *http.Request) {
		e.reloads.Add(1)
		w.WriteHeader(204)
	})
	bmux.Handle("/", bsrv.Handler())
	brokerURL := serveTLS(t, bmux, rot(pki.IdentityBroker).ServerTLSConfig(pki.IdentityApp))

	// Fake agent: health, USB, CRL, network tools and pcap.
	amux := http.NewServeMux()
	jsonH := func(v any) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			e.agentMu.Lock()
			e.agentHits = append(e.agentHits, r.Method+" "+r.URL.Path+" peers="+r.Header.Get("X-CSD-Mgmt-Peers"))
			e.agentMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		}
	}
	amux.HandleFunc("GET /agent/v1/health", jsonH(contracts.Health{Component: "agent", Status: "ok"}))
	amux.HandleFunc("GET /agent/v1/usb/topology", jsonH(contracts.USBNode{}))
	amux.Handle("GET /agent/v1/pki/crl", pki.CRLHandler(ca))
	amux.HandleFunc("GET /agent/v1/network/interfaces", jsonH([]map[string]any{{"name": "eth0", "addresses": []string{"192.0.2.10/24"}}}))
	amux.HandleFunc("POST /agent/v1/network/tools/ping", jsonH(map[string]any{"host": "192.0.2.1", "sent": 1, "received": 1}))
	amux.HandleFunc("GET /agent/v1/pcap/captures", jsonH([]any{}))
	amux.HandleFunc("GET /agent/v1/pcap/rings", jsonH([]any{}))
	amux.HandleFunc("GET /agent/v1/services", jsonH(map[string]any{"items": []any{}}))
	amux.HandleFunc("GET /agent/v1/system/services", jsonH([]map[string]any{{"name": "csd-app", "unit": "csd-app.service", "active_state": "active"}}))
	amux.HandleFunc("GET /agent/v1/network/wifi/status", jsonH(map[string]any{"devices": []any{}}))
	amux.HandleFunc("GET /agent/v1/network/transactions", jsonH(map[string]any{"items": []any{}}))
	amux.HandleFunc("GET /agent/v1/network/wifi/transactions", jsonH(map[string]any{"items": []any{}}))
	agentURL := serveTLS(t, amux, rot(pki.IdentityAgent).ServerTLSConfig(pki.IdentityApp))

	e.addr = freePort(t)
	cfg := fmt.Sprintf(`state_dir: %s
timezone: Europe/Stockholm
database:
  driver: sqlite
app:
  broker_url: %s
  agent_url: %s
  listeners:
    - { service: web, address: "%s", tls: none }
log:
  level: debug
`, e.state, brokerURL, agentURL, e.addr)
	e.cfgPath = filepath.Join(e.state, "csd.yaml")
	if err := os.WriteFile(e.cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return e
}

func serveTLS(t *testing.T, h http.Handler, cfg *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return "https://" + ln.Addr().String()
}

// start runs csd-app until the test ends.
func (e *env) start() {
	e.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- run(ctx, []string{"--config", e.cfgPath}, io.Discard, e.stderr) }()
	e.t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				e.t.Errorf("run: %v", err)
			}
		case <-time.After(20 * time.Second):
			e.t.Error("csd-app did not stop")
		}
	})
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			e.t.Fatalf("csd-app exited: %v\n%s", err, e.stderr.String())
		default:
		}
		if res, err := http.Get("http://" + e.addr + "/healthz"); err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	e.t.Fatalf("csd-app not ready\n%s", e.stderr.String())
}

type resp struct {
	status int
	hdr    http.Header
	body   []byte
}

func (r resp) json(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.body, &m); err != nil {
		t.Fatalf("not JSON (%d): %s", r.status, r.body)
	}
	return m
}

func (e *env) do(method, path string, body any, hdr ...string) resp {
	e.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://"+e.addr+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-CSD-Client", "web")
	req.Header.Set("X-CSD-Client-Id", "itest-1")
	if e.token != "" {
		req.Header.Set("Authorization", "Bearer "+e.token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, b}
}

func TestIntegration(t *testing.T) {
	e := newEnv(t)
	e.start()
	if r := e.do("GET", "/api/v1/devices", nil); r.status != 401 {
		t.Fatalf("unauthenticated request: %d %s", r.status, r.body)
	}
	if m := e.do("GET", "/api/v1/health", nil).json(t); len(m) != 1 || m["status"] == nil {
		t.Fatalf("public health must only carry status: %v", m)
	}
	e.login()

	t.Run("route groups smoke", func(t *testing.T) {
		paths := []string{
			"/api/v1/health", "/api/v1/system/info", "/api/v1/openapi.yaml",
			"/api/v1/adapters", "/api/v1/devices", "/api/v1/groups", "/api/v1/sessions", "/api/v1/usb/topology",
			"/api/v1/workspaces", "/api/v1/events", "/api/v1/timeline",
			"/api/v1/triggers", "/api/v1/notifications/targets", "/api/v1/notifications/routes",
			"/api/v1/scripts", "/api/v1/scripts/interpreters",
			"/api/v1/files/categories", "/api/v1/files/list?path=configs",
			"/api/v1/transfers", "/api/v1/transfer/services",
			"/api/v1/storage/targets", "/api/v1/storage/retention",
			"/api/v1/configs/captured", "/api/v1/configs/jobs",
			"/api/v1/plugins",
			"/api/v1/secrets", "/api/v1/secrets/vault", "/api/v1/backups", "/api/v1/diagnostics-bundles",
			"/api/v1/risk-rules", "/api/v1/redaction-rules", "/api/v1/approvals", "/api/v1/maintenance-windows",
			"/api/v1/vendors", "/api/v1/vendor-profiles", "/api/v1/cli/search?q=show",
			"/api/v1/workflows", "/api/v1/macros", "/api/v1/schedules", "/api/v1/runs",
			"/api/v1/network/interfaces", "/api/v1/captures", "/api/v1/services", "/api/v1/pcap/converters",
			"/api/v1/settings/general", "/api/v1/settings/listeners", "/api/v1/settings/acme",
			"/api/v1/profiles/ssh", "/api/v1/profiles/telnet",
			"/api/v1/health/dashboard", "/api/v1/health/thresholds", "/api/v1/health/conditions",
			"/api/v1/system/updates/status", "/api/v1/system/updates/history",
			"/api/v1/backup/sections", "/api/v1/diagnostics/sources", "/api/v1/system/services",
			"/api/v1/network/wifi/status", "/api/v1/network/transactions",
			"/api/v1/macro-runs", "/api/v1/workflow-nodes", "/api/v1/workflows/schema", "/api/v1/search/presets",
			"/", "/popout/session/s1",
		}
		for _, p := range paths {
			if r := e.do("GET", p, nil); r.status != 200 {
				t.Errorf("GET %s: %d %s", p, r.status, r.body)
			}
		}
		r := e.do("POST", "/api/v1/diff", map[string]any{"left": map[string]any{"text": "a\n"}, "right": map[string]any{"text": "b\n"}})
		if r.status != 200 {
			t.Errorf("diff: %d %s", r.status, r.body)
		}
		r = e.do("POST", "/api/v1/network/tools/ping", map[string]any{"target": "192.0.2.1", "interface": "eth0", "count": 1})
		if r.status != 200 {
			t.Errorf("ping: %d %s", r.status, r.body)
		}
		e.agentMu.Lock()
		hits := strings.Join(e.agentHits, "\n")
		e.agentMu.Unlock()
		if !strings.Contains(hits, "POST /agent/v1/network/tools/ping peers=127.0.0.1") {
			t.Errorf("mgmt peer header not forwarded:\n%s", hits)
		}
		// ADR-026: state-changing requests need X-CSD-Client.
		req, _ := http.NewRequest("POST", "http://"+e.addr+"/api/v1/devices", strings.NewReader(`{"name":"x"}`))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 403 {
			t.Errorf("missing X-CSD-Client: %d", res.StatusCode)
		}
	})

	t.Run("system info and health", func(t *testing.T) {
		m := e.do("GET", "/api/v1/system/info", nil).json(t)
		if m["version"] != obs.Version || m["timezone"] != "Europe/Stockholm" {
			t.Errorf("%v", m)
		}
		h := e.do("GET", "/api/v1/health", nil).json(t)
		comps := map[string]string{}
		for _, c := range h["components"].([]any) {
			cm := c.(map[string]any)
			comps[cm["component"].(string)] = cm["status"].(string)
		}
		for _, c := range []string{"app", "broker", "agent", "database", "vault"} {
			if comps[c] != "ok" {
				t.Errorf("component %s: %q (%s)", c, comps[c], h)
			}
		}
	})

	t.Run("devices persist in sqlite", func(t *testing.T) {
		r := e.do("POST", "/api/v1/devices", map[string]any{"name": "FGT-LAB-A"})
		if r.status != 201 {
			t.Fatalf("%d %s", r.status, r.body)
		}
		items := e.do("GET", "/api/v1/devices", nil).json(t)["items"].([]any)
		if len(items) != 1 {
			t.Fatal(items)
		}
		id := items[0].(map[string]any)["id"].(string)
		if r := e.do("GET", "/api/v1/devices/"+id+"/inventory", nil); r.status != 200 {
			t.Fatalf("inventory %d %s", r.status, r.body)
		}
		if r := e.do("POST", "/api/v1/logs/search", map[string]any{"query": "boot", "limit": 10}); r.status != 200 {
			t.Fatalf("logs search %d %s", r.status, r.body)
		}
	})

	t.Run("secrets never return plaintext", func(t *testing.T) {
		const val = "Pl41ntext-Value-9f3c2b"
		variants := []string{val, base64.StdEncoding.EncodeToString([]byte(val)), base64.RawURLEncoding.EncodeToString([]byte(val))}
		check := func(r resp, what string) {
			for _, v := range variants {
				if bytes.Contains(r.body, []byte(v)) {
					t.Fatalf("%s leaked secret value: %s", what, r.body)
				}
			}
		}
		r := e.do("POST", "/api/v1/secrets", map[string]any{"name": "lab-admin", "kind": "password", "value": val})
		if r.status != 201 {
			t.Fatalf("create: %d %s", r.status, r.body)
		}
		check(r, "create")
		id := r.json(t)["id"].(string)
		check(e.do("GET", "/api/v1/secrets", nil), "list")
		check(e.do("GET", "/api/v1/secrets/"+id, nil), "get")
		check(e.do("PUT", "/api/v1/secrets/"+id, map[string]any{"value": val + "2"}), "replace")
		check(e.do("POST", "/api/v1/backups", map[string]any{"include_secrets": true}), "backup")
		if r := e.do("POST", "/api/v1/backups", map[string]any{"include_secrets": true}); r.status != 400 {
			t.Errorf("include_secrets accepted over REST: %d", r.status)
		}
		if r := e.do("GET", "/api/v1/secrets", nil, "X-CSD-Client", "mcp"); r.status != 200 {
			t.Logf("secrets list as mcp client header: %d", r.status) // header only marks REST/WEB; MCP is a separate transport
		}
		if strings.Contains(e.stderr.String(), val) {
			t.Fatal("secret value in logs")
		}
	})

	t.Run("risk rule change reloads broker policy", func(t *testing.T) {
		before := e.reloads.Load()
		r := e.do("POST", "/api/v1/risk-rules", map[string]any{"name": "no factory reset", "pattern": "^execute factory-reset",
			"scope": "global", "action": "block", "enabled": true})
		if r.status != 201 && r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
		if e.reloads.Load() <= before {
			t.Fatal("broker policy reload not called")
		}
	})

	t.Run("workspaces REST", func(t *testing.T) {
		r := e.do("PUT", "/api/v1/workspaces/ws1", map[string]any{"name": "Lab", "layout": map[string]any{"panes": 2}})
		if r.status != 200 {
			t.Fatalf("%d %s", r.status, r.body)
		}
		if m := e.do("GET", "/api/v1/workspaces/ws1", nil).json(t); m["name"] != "Lab" {
			t.Fatal(m)
		}
	})

	t.Run("mcp tools/list", func(t *testing.T) {
		post := func(sid, body string) (*http.Response, []byte) {
			req, _ := http.NewRequest("POST", "http://"+e.addr+"/mcp", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("Authorization", "Bearer "+e.token)
			if sid != "" {
				req.Header.Set("Mcp-Session-Id", sid)
			}
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			b, _ := io.ReadAll(res.Body)
			return res, b
		}
		res, b := post("", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"itest","version":"1"}}}`)
		sid := res.Header.Get("Mcp-Session-Id")
		if res.StatusCode != 200 || sid == "" {
			t.Fatalf("initialize %d %s", res.StatusCode, b)
		}
		post(sid, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
		_, b = post(sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
		var out struct {
			Result struct {
				Tools []struct {
					Name string `json:"name"`
				} `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatal(err, string(b))
		}
		have := map[string]bool{}
		for _, tl := range out.Result.Tools {
			have[tl.Name] = true
		}
		for _, want := range []string{
			"list_adapters", "send_input", // core
			"list_macros", "run_macro", "list_workflows", "run_workflow", "get_run", "cancel_run", // workflows
			"list_scripts", "run_script", // scripts
			"ping", "list_interfaces", "list_captures", "start_capture", "convert_console_to_pcap", // network
			"list_files", "read_file", "write_file", "file_checksum", // files
			"capture_config", "preview_config_deploy", "apply_config_deploy", // config
			"cli_library_search",          // vendor
			"list_events", "get_timeline", // logs
			"list_approvals", "get_approval", // approvals (read-only)
			"list_plugin_tools",          // plugins
			"search_logs", "replay_meta", // logs
		} {
			if !have[want] {
				t.Errorf("tools/list missing %s", want)
			}
		}
		for name := range have {
			for _, bad := range []string{"approve", "deny", "secret", "install_plugin", "update", "risk_rule", "configure_interface"} {
				if strings.Contains(name, bad) {
					t.Errorf("forbidden MCP tool exposed (ADR-024): %s", name)
				}
			}
		}
	})

	t.Run("healthcheck flag", func(t *testing.T) {
		var out bytes.Buffer
		if err := run(context.Background(), []string{"--config", e.cfgPath, "--healthcheck"}, &out, io.Discard); err != nil {
			t.Fatal(err, out.String())
		}
	})
}

func TestHealthcheckFails(t *testing.T) {
	ls := []server.Listener{{Address: freePort(t), TLS: server.TLSPlain}}
	if err := healthcheck(context.Background(), ls, io.Discard); err == nil {
		t.Fatal("expected failure on closed port")
	}
	if err := healthcheck(context.Background(), nil, io.Discard); err == nil {
		t.Fatal("no listeners")
	}
}

func TestRunErrors(t *testing.T) {
	dir := t.TempDir()
	addr := freePort(t)
	p := filepath.Join(dir, "csd.yaml")
	cfg := "state_dir: " + dir + "\napp:\n  broker_url: https://127.0.0.1:1\n  agent_url: https://127.0.0.1:2\n  listeners:\n    - { service: web, address: \"" + addr + "\", tls: none }\n"
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cases := []struct {
		args []string
		sub  string
	}{
		{[]string{"--config", filepath.Join(dir, "missing.yaml")}, ""},
		{[]string{"--config", p, "--broker-url", "http://127.0.0.1:1"}, "insecure-dev"},
		{[]string{"--config", p, "--insecure-dev"}, "http://"},
		{[]string{"--config", p, "--insecure-dev", "--broker-url", "http://127.0.0.1:1", "--agent-url", "none", "--listen", "192.0.2.10:443"}, "loopback"},
		{[]string{"--config", p}, "certificate"},
		{[]string{"--config", p, "--listen", "x,tls"}, ""},
		{[]string{"--config", p, "--healthcheck"}, ""},
	}
	for _, c := range cases {
		err := run(ctx, c.args, io.Discard, io.Discard)
		if err == nil || (c.sub != "" && !strings.Contains(err.Error(), c.sub)) {
			t.Errorf("%v: %v", c.args, err)
		}
	}
}

func TestInsecureDevRun(t *testing.T) {
	dir := t.TempDir()
	fb := apitest.NewFakeBroker()
	bsrv := brokerapi.New(fb, brokerapi.Options{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: bsrv.Handler(), ReadHeaderTimeout: time.Second}
	go func() { _ = hs.Serve(ln) }()
	defer hs.Close()
	addr := freePort(t)
	cfg := fmt.Sprintf("state_dir: %s\napp:\n  listeners:\n    - { service: web, address: \"%s\", tls: none }\n", dir, addr)
	p := filepath.Join(dir, "csd.yaml")
	_ = os.WriteFile(p, []byte(cfg), 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"--insecure-dev", "--config", p, "--broker-url", "http://" + ln.Addr().String(), "--agent-url", "none"}, io.Discard, io.Discard)
	}()
	ok := false
	for i := 0; i < 400 && !ok; i++ {
		select {
		case err := <-done:
			t.Fatal("exited:", err)
		default:
		}
		if res, err := http.Get("http://" + addr + "/api/v1/health"); err == nil {
			res.Body.Close()
			ok = res.StatusCode == 200
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("not healthy")
	}
}

func TestSetupACME(t *testing.T) {
	dir := t.TempDir()
	d, err := db.Open(context.Background(), db.Options{DSN: filepath.Join(dir, "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	c := config.Default()
	c.StateDir = dir
	ls := []server.Listener{{Address: "192.0.2.10:443", TLS: server.TLSACME}, {Address: "127.0.0.1:8080", TLS: server.TLSPlain}}
	m, providers := setupACME(context.Background(), c, d, ls, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if m != nil || len(providers) != 0 {
		t.Fatal("ACME is not configured: no manager, no providers")
	}
	if ls[0].TLS != server.TLSSelfSigned {
		t.Fatal("acme listener not downgraded to self-signed", ls[0].TLS)
	}
	// enabled but unreachable CA settings must not fail startup
	_ = d.Settings().Set(context.Background(), "app.acme", map[string]any{"enabled": true, "directory_url": "https://acme.invalid/dir",
		"email": "ops@example.com", "domains": []string{"csd.example.com"}, "challenge": "http-01"})
	ls2 := []server.Listener{{Address: "192.0.2.10:443", TLS: server.TLSACME}}
	m, providers = setupACME(context.Background(), c, d, ls2, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if m != nil && len(providers) != 1 {
		t.Fatal("manager without provider")
	}
	if m == nil && ls2[0].TLS != server.TLSSelfSigned {
		t.Fatal("not downgraded")
	}
}
