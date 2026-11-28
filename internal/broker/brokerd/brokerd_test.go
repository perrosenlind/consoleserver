package brokerd

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/brokerclient"
	"github.com/perrosenlind/consoleserver/internal/broker/backend/fake"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
	"github.com/perrosenlind/consoleserver/internal/pki"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

const key = "usb-serial:0403:6001:FT000001"

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func env(t *testing.T, yaml string) (cfgPath, state string) {
	t.Helper()
	state = t.TempDir()
	cfgPath = filepath.Join(t.TempDir(), "csd.yaml")
	if err := os.WriteFile(cfgPath, []byte("state_dir: "+state+"\n"+yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"CSD_CONFIG", "CSD_STATE_DIR", "CSD_LOG_LEVEL", "NOTIFY_SOCKET", "WATCHDOG_USEC"} {
		t.Setenv(k, "")
	}
	return cfgPath, state
}

type running struct {
	addr   string
	cancel context.CancelFunc
	done   chan struct{}
	err    error
	log    *syncBuf
}

func (r *running) stop(t *testing.T) {
	t.Helper()
	r.cancel()
	select {
	case <-r.done:
		if r.err != nil {
			t.Fatal(r.err)
		}
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("broker did not stop")
	}
}

func start(t *testing.T, s *Settings, hk Hooks) *running {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{cancel: cancel, done: make(chan struct{}), log: &syncBuf{}}
	ready := make(chan string, 1)
	hk.Ready = func(a string) { ready <- a }
	if hk.ReconcileEvery == 0 {
		hk.ReconcileEvery = 50 * time.Millisecond
	}
	if hk.SyncWait == 0 {
		hk.SyncWait = 100 * time.Millisecond
	}
	if hk.HealthTimeout == 0 {
		hk.HealthTimeout = testutil.Timeout(t) / 4 // generous under -race ./... load
	}
	go func() { r.err = Run(ctx, s, r.log, hk); close(r.done) }()
	select {
	case r.addr = <-ready:
	case <-r.done:
		cancel()
		t.Fatalf("run: %v\n%s", r.err, r.log)
	case <-time.After(testutil.Timeout(t)):
		cancel()
		t.Fatal("broker did not start")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(testutil.Timeout(t)):
		}
	})
	return r
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	testutil.Eventually(t, what, f)
}

func TestParse(t *testing.T) {
	cfg, state := env(t, `broker:
  listen: 127.0.0.1:7999
  session_ring: 64KiB
  max_sessions: 9
  serial_over_ip:
    - {adapter: CONSOLE-01, protocol: rfc2217, address: "127.0.0.1:7001"}
`)
	s, err := Parse([]string{"--config", cfg}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if s.Listen != "127.0.0.1:7999" || s.RingBytes != 64<<10 || s.MaxSessions != 9 || len(s.SOL) != 1 ||
		s.KnownHosts != filepath.Join(state, "db", "known_hosts") || s.LockTTL != 30*time.Second || s.AgentURL != "https://127.0.0.1:7443" {
		t.Fatalf("%+v", s)
	}
	s, err = Parse([]string{"--config", cfg, "--listen", "127.0.0.1:0", "--session-ring", "128KiB", "--lock-ttl", "5s",
		"--max-sessions", "3", "--known-hosts", "/x/kh", "--log-level", "debug", "--state-dir", "/srv/csd",
		"--sol", "adapter=A,proto=raw,addr=127.0.0.1:7002,max=2"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if s.Listen != "127.0.0.1:0" || s.RingBytes != 128<<10 || s.LockTTL != 5*time.Second || s.MaxSessions != 3 ||
		s.KnownHosts != "/x/kh" || s.LogLevel != "debug" || s.StateDir != "/srv/csd" || len(s.SOL) != 2 || s.SOL[1].MaxClients != 2 {
		t.Fatalf("%+v", s)
	}
	if s, _ := Parse([]string{"--version"}, io.Discard); !s.ShowVersion {
		t.Fatal("version")
	}
}

func TestParseErrors(t *testing.T) {
	cfg, _ := env(t, "")
	for name, args := range map[string][]string{
		"flag":       {"--nope"},
		"args":       {"--config", cfg, "x"},
		"ring":       {"--config", cfg, "--session-ring", "x"},
		"listen":     {"--config", cfg, "--listen", "x"},
		"state":      {"--config", cfg, "--state-dir", "rel"},
		"agenturl":   {"--config", cfg, "--agent-url", "ftp://x"},
		"plainagent": {"--config", cfg, "--agent-url", "http://127.0.0.1:1"},
		"insecure":   {"--config", cfg, "--insecure-dev", "--listen", "192.0.2.1:7444"},
		"insecure2":  {"--config", cfg, "--insecure-dev", "--listen", "127.0.0.1:0", "--agent-url", "http://192.0.2.1:7443"},
		"tls":        {"--config", cfg, "--tls-cert", "a"},
		"ttl":        {"--config", cfg, "--lock-ttl", "-1s"},
		"sol":        {"--config", cfg, "--sol", "adapter=A,proto=ftp,addr=127.0.0.1:1"},
		"solkv":      {"--config", cfg, "--sol", "nokv"},
		"solkey":     {"--config", cfg, "--sol", "zz=1"},
		"solmax":     {"--config", cfg, "--sol", "adapter=A,addr=127.0.0.1:1,max=0"},
		"config":     {"--config", "/nonexistent.yaml"},
	} {
		if _, err := Parse(args, io.Discard); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	bad, _ := env(t, "broker:\n  serial_over_ip: [{adapter: A, protocol: raw, address: \"0.0.0.0:7001\"}]\n")
	if _, err := Parse([]string{"--config", bad}, io.Discard); err == nil {
		t.Error("wildcard SoIP must be refused")
	}
	bad2, _ := env(t, "broker:\n  max_sessions: [x]\n")
	if _, err := Parse([]string{"--config", bad2}, io.Discard); err == nil {
		t.Error("bad section")
	}
}

func TestSOLSpecValidate(t *testing.T) {
	ok := SOLSpec{Adapter: "A", Protocol: "raw", Address: "127.0.0.1:7001"}
	if err := ok.Validate(); err != nil || !ok.On() {
		t.Fatal(err)
	}
	off := false
	for _, s := range []SOLSpec{
		{Protocol: "raw", Address: "127.0.0.1:1"},
		{Adapter: "A", Protocol: "raw", Address: "x"},
		{Adapter: "A", Protocol: "raw", Address: "127.0.0.1:0"},
		{Adapter: "A", Protocol: "raw", Address: "127.0.0.1:1", MaxClients: -1},
	} {
		if s.Validate() == nil {
			t.Errorf("%+v accepted", s)
		}
	}
	if (SOLSpec{Adapter: "A", Protocol: "raw", Address: "0.0.0.0:7001", AllowAny: true}).Validate() != nil {
		t.Fatal("allow_any")
	}
	if (SOLSpec{Enabled: &off}).On() {
		t.Fatal("enabled")
	}
}

func TestMainVersionAndErrors(t *testing.T) {
	var out bytes.Buffer
	if code := Main(context.Background(), []string{"--version"}, &out, io.Discard); code != 0 || !strings.HasPrefix(out.String(), "csd-broker ") {
		t.Fatal(code, out.String())
	}
	if code := Main(context.Background(), []string{"--bogus"}, io.Discard, io.Discard); code != 2 {
		t.Fatal(code)
	}
	cfg, _ := env(t, "")
	var errb bytes.Buffer
	if code := Main(context.Background(), []string{"--config", cfg, "--listen", "127.0.0.1:0"}, io.Discard, &errb); code != 1 || !strings.Contains(errb.String(), "pki issue broker") {
		t.Fatal(code, errb.String())
	}
	if code := Main(context.Background(), []string{"--config", cfg, "--healthcheck"}, io.Discard, io.Discard); code != 1 {
		t.Fatal(code)
	}
	if code := Main(context.Background(), []string{"--config", cfg, "--insecure-dev", "--listen", "127.0.0.1:1", "--agent-url", "http://127.0.0.1:1", "--healthcheck"}, io.Discard, io.Discard); code != 1 {
		t.Fatal(code)
	}
}

// devBroker runs the broker in insecure-dev mode against a fake agent.
func devBroker(t *testing.T, yaml string) (*fake.Backend, *Settings, string) {
	t.Helper()
	fb := fake.New()
	fb.AddPort(key)
	agent := httptest.NewServer(fake.NewAgentHandler(fb))
	t.Cleanup(agent.Close)
	cfg, state := env(t, yaml)
	s, err := Parse([]string{"--config", cfg, "--insecure-dev", "--listen", "127.0.0.1:0", "--agent-url", agent.URL}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return fb, s, state
}

func openDB(t *testing.T, state string) *db.DB {
	t.Helper()
	d, err := db.Open(context.Background(), db.Options{DSN: filepath.Join(state, "db", "csd.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func TestRunDevLifecycle(t *testing.T) {
	fb, s, state := devBroker(t, "")
	d := openDB(t, state)
	// A SoIP listener configured in the DB (by the app).
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	solAddr := ln.Addr().String()
	ln.Close()
	_ = d.Settings().Set(context.Background(), SOLSettingKey, []SOLSpec{{Adapter: "CONSOLE-01", Protocol: "raw", Address: solAddr},
		{Adapter: "x", Protocol: "bad", Address: "127.0.0.1:1"}})

	r := start(t, s, Hooks{})
	bc, err := brokerclient.New("http://"+r.addr, nil, brokerclient.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// Hotplug sync: the fake agent's port appears as CONSOLE-01.
	var adapterID string
	eventually(t, "adapter synced", func() bool {
		a, err := d.Adapters().GetByKey(ctx, key)
		adapterID = a.ID
		return err == nil && a.Name == "CONSOLE-01" && !a.Configured
	})
	// Background logging toggled in the DB opens a session within one reconcile.
	bg := true
	_, _ = d.Adapters().UpdateConfig(ctx, adapterID, db.AdapterConfig{BackgroundLog: &bg})
	var sess contracts.Session
	eventually(t, "background session", func() bool {
		ss, _ := bc.ListSessions(ctx)
		if len(ss) == 1 && ss[0].Logging {
			sess = ss[0]
			return true
		}
		return false
	})
	if sess.Target != adapterID || sess.LogKey != adapterID {
		t.Fatalf("%+v", sess)
	}
	// Serial-over-IP (raw) carries RX.
	var c net.Conn
	eventually(t, "sol listening", func() bool { c, err = net.Dial("tcp", solAddr); return err == nil })
	defer c.Close()
	// The SoIP client attaches asynchronously: wait for its attachment
	// instead of sleeping (RX injected before it is attached is not sent).
	eventually(t, "sol client attached", func() bool {
		got, err := bc.GetSession(ctx, sess.ID)
		if err != nil {
			return false
		}
		for _, cl := range got.Clients {
			if cl.Source == contracts.SourceTCP {
				return true
			}
		}
		return false
	})
	_ = fb.InjectRX(key, []byte("via-sol"))
	buf := make([]byte, 64)
	_ = c.SetReadDeadline(time.Now().Add(testutil.Timeout(t)))
	n, err := c.Read(buf)
	if err != nil || !strings.Contains(string(buf[:n]), "via-sol") {
		t.Fatal(n, err)
	}
	// Automation input passes the loaded policy.
	if err := bc.Send(ctx, sess.ID, contracts.TXRequest{Data: []byte("show version\r"), Principal: contracts.Principal{Name: "t", Source: contracts.SourceREST}}); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post("http://"+r.addr+"/broker/v1/policy/reload", "application/json", nil)
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(err, resp)
	}
	resp.Body.Close()
	s.Listen = r.addr
	var out bytes.Buffer
	if code := Healthcheck(ctx, s, &out); code != 0 || !strings.Contains(out.String(), "broker") {
		t.Fatal(code, out.String())
	}
	r.stop(t)

	// Restart: the session comes back with the same id.
	s.Listen = "127.0.0.1:0"
	r2 := start(t, s, Hooks{})
	bc2, _ := brokerclient.New("http://"+r2.addr, nil, brokerclient.Options{})
	eventually(t, "restored", func() bool {
		got, err := bc2.GetSession(ctx, sess.ID)
		return err == nil && got.State != contracts.SessionClosed
	})
	if os.Getenv("BROKERD_DEBUG") != "" {
		r2.stop(t)
		t.Log(r.log.String())
		t.Log(r2.log.String())
	}
}

func TestRunErrors(t *testing.T) {
	_, s, state := devBroker(t, "")
	s.LogLevel = "loud"
	if err := Run(context.Background(), s, io.Discard, Hooks{}); err == nil {
		t.Fatal("bad level")
	}
	s.LogLevel = "info"
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	s.Listen = ln.Addr().String()
	if err := Run(context.Background(), s, io.Discard, Hooks{ListenRetry: time.Millisecond}); err == nil {
		t.Fatal("address in use")
	}
	// Unwritable known_hosts location.
	s.Listen = "127.0.0.1:0"
	s.KnownHosts = filepath.Join(state, "file", "known_hosts")
	_ = os.WriteFile(filepath.Join(state, "file"), []byte("x"), 0o600)
	if err := Run(context.Background(), s, io.Discard, Hooks{}); err == nil {
		t.Fatal("known_hosts")
	}
	// Database cannot be opened.
	s.StateDir = "/dev/null/csd"
	if err := Run(context.Background(), s, io.Discard, Hooks{}); err == nil {
		t.Fatal("db")
	}
}

func TestRunMTLS(t *testing.T) {
	fb := fake.New()
	fb.AddPort(key)
	cfg, state := env(t, "")
	ca, err := pki.InitCA(state, pki.CAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"agent", "broker", "app"} {
		if _, err := ca.IssueToDisk(c, pki.IssueOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	agentRot, err := pki.NewRotator(pki.RotatorOptions{StateDir: state, Component: "agent", Renew: pki.LocalRenewer(ca, pki.IssueOptions{})})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/agent/v1/pki/renew", pki.RenewHandler(ca, pki.IssueOptions{}))
	mux.Handle("/agent/v1/pki/crl", pki.CRLHandler(ca))
	mux.Handle("/", fake.NewAgentHandler(fb))
	agent := httptest.NewUnstartedServer(mux)
	agent.TLS = agentRot.ServerTLSConfig()
	agent.StartTLS()
	defer agent.Close()

	s, err := Parse([]string{"--config", cfg, "--listen", "127.0.0.1:0", "--agent-url", agent.URL}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	r := start(t, s, Hooks{})
	appRot, _ := pki.NewRotator(pki.RotatorOptions{StateDir: state, Component: "app"})
	bc, err := brokerclient.New("https://"+r.addr, appRot.ClientTLSConfig("broker"),
		brokerclient.Options{RequestTimeout: testutil.Timeout(t), DialTimeout: testutil.Timeout(t)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := testutil.Context(t)
	// The adapter reaches the DB through the broker's asynchronous hotplug
	// sync; under CI load the first open can race it and get not_found.
	var sess contracts.Session
	testutil.Eventually(t, "adapter synced and session opened", func() bool {
		sess, err = bc.OpenSession(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: key,
			Principal: contracts.Principal{Name: "t", Source: contracts.SourceREST}})
		if err != nil && !strings.Contains(err.Error(), "not_found") {
			t.Fatal(err)
		}
		return err == nil
	})
	if sess.Target == key || sess.Target == "" {
		t.Fatal("target must be normalised to the adapter id", sess.Target)
	}
	// The broker's own identity may only read health.
	brot, _ := pki.NewRotator(pki.RotatorOptions{StateDir: state, Component: "broker"})
	self := brot.HTTPClient("broker")
	self.Timeout = testutil.Timeout(t)
	for path, want := range map[string]int{"/broker/v1/health": 200, "/broker/v1/sessions": 403, "/broker/v1/sol/listeners": 403} {
		resp, err := self.Get("https://" + r.addr + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: %d want %d", path, resp.StatusCode, want)
		}
	}
	app := appRot.HTTPClient("broker")
	app.Timeout = testutil.Timeout(t)
	resp, err := app.Post("https://"+r.addr+"/broker/v1/sol/reload", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("app sol reload: %d", resp.StatusCode)
	}
	s.Listen = r.addr
	if code := Healthcheck(ctx, s, io.Discard); code != 0 {
		t.Fatal(code)
	}
	// The api self-probe completes an mTLS handshake with the broker's own certificate.
	tmR, err := setupTLS(s, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if err := listenerCheck(r.addr, tmR.probeTLS())(ctx); err != nil {
		t.Fatal("rotator probe:", err)
	}
	if (&tlsMaterial{}).probeTLS() != nil {
		t.Fatal("insecure mode must probe plain TCP")
	}
	// Manual TLS override with the same material.
	bd := pki.ComponentDir(state, "broker")
	m := *s
	m.TLSCert, m.TLSKey, m.TLSCA = filepath.Join(bd, "cert.pem"), filepath.Join(bd, "key.pem"), filepath.Join(bd, "ca.pem")
	if code := Healthcheck(ctx, &m, io.Discard); code != 0 {
		t.Fatal("manual healthcheck", code)
	}
	if _, err := manualTLS(m.TLSCert, m.TLSKey, filepath.Join(bd, "missing")); err == nil {
		t.Fatal("ca")
	}
	if _, err := manualTLS(m.TLSCert, filepath.Join(bd, "missing"), m.TLSCA); err == nil {
		t.Fatal("key")
	}
	empty := filepath.Join(t.TempDir(), "e.pem")
	_ = os.WriteFile(empty, []byte("x"), 0o600)
	if _, err := manualTLS(m.TLSCert, m.TLSKey, empty); err == nil {
		t.Fatal("empty ca")
	}
	m.TLSKey = filepath.Join(bd, "missing")
	if code := Healthcheck(ctx, &m, io.Discard); code != 1 {
		t.Fatal(code)
	}
	app.CloseIdleConnections()
	self.CloseIdleConnections()
	r.stop(t)

	// The manual mode serves too.
	m.TLSKey = filepath.Join(bd, "key.pem")
	m.Listen = "127.0.0.1:0"
	r2 := start(t, &m, Hooks{})
	m.Listen = r2.addr
	if code := Healthcheck(ctx, &m, io.Discard); code != 0 {
		t.Fatal(code)
	}
	tmM, err := manualTLS(m.TLSCert, m.TLSKey, m.TLSCA)
	if err != nil {
		t.Fatal(err)
	}
	if err := listenerCheck(r2.addr, tmM.probeTLS())(ctx); err != nil {
		t.Fatal("manual probe:", err)
	}
}

func TestAuthorizerNoCert(t *testing.T) {
	az := authorizer(Matrix())
	if err := az(httptest.NewRequest("GET", "/broker/v1/sessions", nil)); err == nil {
		t.Fatal("plain request must be refused")
	}
	if dialAddr("0.0.0.0:1") != "127.0.0.1:1" || dialAddr("x") != "x" || dialAddr("192.0.2.1:1") != "192.0.2.1:1" {
		t.Fatal("dialAddr")
	}
	if !isLoopback("localhost:1") || isLoopback("192.0.2.1:1") || !isLoopback("127.0.0.1") {
		t.Fatal("loopback")
	}
}
