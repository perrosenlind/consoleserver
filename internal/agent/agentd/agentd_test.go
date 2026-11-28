package agentd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/agent/portmgr"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/pki"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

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

// env prepares an isolated config + state dir and returns the config path.
func env(t *testing.T, yaml string) (cfgPath, state string) {
	t.Helper()
	state = t.TempDir()
	cfgPath = filepath.Join(t.TempDir(), "csd.yaml")
	if err := os.WriteFile(cfgPath, []byte("state_dir: "+state+"\n"+yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CSD_CONFIG", "")
	t.Setenv("CSD_STATE_DIR", "")
	t.Setenv("CSD_LOG_LEVEL", "")
	t.Setenv("NOTIFY_SOCKET", "")
	t.Setenv("WATCHDOG_USEC", "")
	return cfgPath, state
}

// initPKI creates a CA and certificates for the given components.
func initPKI(t *testing.T, state string, comps ...string) *pki.CA {
	t.Helper()
	ca, err := pki.InitCA(state, pki.CAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range comps {
		if _, err := ca.IssueToDisk(c, pki.IssueOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return ca
}

func fakeNet() netsvc.Deps {
	return netsvc.Deps{Runner: systest.NewRunner(), FS: systest.NewFS(), Netlink: systest.NewNetlink(), Clock: systest.NewClock()}
}

func noUevents(ctx context.Context) (<-chan struct{}, error) { return make(chan struct{}), nil }

type running struct {
	addr   string
	cancel context.CancelFunc
	done   chan error
	log    *syncBuf
}

func start(t *testing.T, s *Settings, hk Hooks) *running {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{cancel: cancel, done: make(chan error, 1), log: &syncBuf{}}
	ready := make(chan string, 1)
	hk.Ready = func(a string) { ready <- a }
	if hk.Uevents == nil {
		hk.Uevents = noUevents
	}
	if hk.SystemDeps.FS == nil {
		hk.SystemDeps = fakeSystem()
	}
	go func() { r.done <- Run(ctx, s, r.log, hk) }()
	select {
	case r.addr = <-ready:
	case err := <-r.done:
		cancel()
		t.Fatalf("run: %v\n%s", err, r.log)
	case <-time.After(testutil.Timeout(t)):
		cancel()
		t.Fatal("agent did not start")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-r.done:
		case <-time.After(testutil.Timeout(t)):
			t.Error("agent did not stop")
		}
	})
	return r
}

func TestParseDefaultsAndOverrides(t *testing.T) {
	cfg, state := env(t, `agent:
  listen: 127.0.0.1:7999
  ring_size: 2MiB
  sysfs_root: /tmp/sys
  include_platform: [ttyAMA0]
  rescan: 5s
  max_streams: 7
  network_services: false
  allow_root_shell: true
  management_interfaces: [eth0]
app:
  listeners:
    - {service: web, address: "192.0.2.10:443", tls: self-signed}
`)
	s, err := Parse([]string{"--config", cfg}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if s.Listen != "127.0.0.1:7999" || s.RingSize != 2<<20 || s.SysfsRoot != "/tmp/sys" || s.DevRoot != "/dev" ||
		s.Rescan != 5*time.Second || s.MaxStreams != 7 || s.NetworkServices || !s.AllowRootShell ||
		s.StateDir != state || len(s.IncludePlatform) != 1 || len(s.ListenAddrs) != 1 || s.HealthEvery != 10*time.Second {
		t.Fatalf("%+v", s)
	}
	s, err = Parse([]string{"--config", cfg, "--listen", "127.0.0.1:0", "--ring-size", "64KiB", "--dev-root", "/x",
		"--include-platform", "a,b", "--storage-paths", "/", "--allow-root-shell=false", "--rescan", "1s",
		"--health-interval", "2s", "--max-streams", "3", "--log-level", "debug", "--state-dir", "/srv/csd"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if s.Listen != "127.0.0.1:0" || s.RingSize != 64<<10 || s.DevRoot != "/x" || len(s.IncludePlatform) != 2 ||
		s.AllowRootShell || s.Rescan != time.Second || s.HealthEvery != 2*time.Second || s.MaxStreams != 3 ||
		s.LogLevel != "debug" || s.StateDir != "/srv/csd" {
		t.Fatalf("%+v", s)
	}
	t.Setenv("CSD_STATE_DIR", "/var/tmp/csd-env")
	if s, err = Parse([]string{"--config", cfg}, io.Discard); err != nil || s.StateDir != "/var/tmp/csd-env" {
		t.Fatal(s, err)
	}
}

func TestParseErrors(t *testing.T) {
	cfg, _ := env(t, "")
	for name, args := range map[string][]string{
		"flag":     {"--nope"},
		"args":     {"--config", cfg, "extra"},
		"ring":     {"--config", cfg, "--ring-size", "x"},
		"insecure": {"--config", cfg, "--insecure-dev", "--listen", "192.0.2.1:7443"},
		"tls":      {"--config", cfg, "--tls-cert", "a"},
		"listen":   {"--config", cfg, "--listen", "nope"},
		"state":    {"--config", cfg, "--state-dir", "rel"},
		"config":   {"--config", "/nonexistent/csd.yaml"},
	} {
		if _, err := Parse(args, io.Discard); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	bad, _ := env(t, "agent:\n  rescan: [1]\n")
	if _, err := Parse([]string{"--config", bad}, io.Discard); err == nil {
		t.Error("bad section")
	}
	s, err := Parse([]string{"--version"}, io.Discard)
	if err != nil || !s.ShowVersion {
		t.Fatal(s, err)
	}
}

func TestMainVersionAndErrors(t *testing.T) {
	var out bytes.Buffer
	if code := Main(context.Background(), []string{"--version"}, &out, io.Discard); code != 0 || !strings.HasPrefix(out.String(), "csd-agent ") {
		t.Fatal(code, out.String())
	}
	if code := Main(context.Background(), []string{"--bogus"}, io.Discard, io.Discard); code != 2 {
		t.Fatal(code)
	}
	cfg, _ := env(t, "")
	// No CA in the state dir: refuses to start with mTLS.
	var errb bytes.Buffer
	if code := Main(context.Background(), []string{"--config", cfg, "--listen", "127.0.0.1:0", "--no-network-services"}, io.Discard, &errb); code != 1 || !strings.Contains(errb.String(), "pki init") {
		t.Fatal(code, errb.String())
	}
	// Healthcheck without a running agent fails.
	if code := Main(context.Background(), []string{"--config", cfg, "--listen", "127.0.0.1:1", "--insecure-dev", "--healthcheck"}, io.Discard, io.Discard); code != 1 {
		t.Fatal(code)
	}
}

func TestMatrix(t *testing.T) {
	m := Matrix()
	if !m.Allowed("/agent/v1/health", pki.IdentityAgent) || !m.Allowed("/agent/v1/health", pki.IdentityBroker) {
		t.Fatal("health")
	}
	if m.Allowed("/agent/v1/serial/ports", pki.IdentityAgent) || !m.Allowed("/agent/v1/network/interfaces", pki.IdentityApp) {
		t.Fatal("matrix")
	}
	if pki.AgentMatrix().Allowed("/agent/v1/health", pki.IdentityAgent) {
		t.Fatal("base matrix must be unchanged")
	}
}

func TestRunInsecureDev(t *testing.T) {
	cfg, _ := env(t, "")
	s, err := Parse([]string{"--config", cfg, "--insecure-dev", "--listen", "127.0.0.1:0", "--sysfs-root", t.TempDir(),
		"--proc-root", t.TempDir()}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	s.RunDir = t.TempDir()
	r := start(t, s, Hooks{NetDeps: fakeNet()})
	base := "http://" + r.addr
	resp, err := http.Get(base + "/agent/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	var h contracts.Health
	_ = json.NewDecoder(resp.Body).Decode(&h)
	resp.Body.Close()
	if h.Component != "agent" || h.Status == "" || h.Checks["api"] != "ok" {
		t.Fatalf("%+v", h)
	}
	// netsvc endpoints are mounted and open in dev mode.
	resp, err = http.Get(base + "/agent/v1/services")
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(err, resp)
	}
	resp.Body.Close()
	resp, err = http.Get(base + "/agent/v1/services/syslog/stats")
	if err != nil || resp.StatusCode != 200 {
		t.Fatal(err, resp)
	}
	resp.Body.Close()
	var out bytes.Buffer
	s.Listen = r.addr
	if code := Healthcheck(context.Background(), s, &out); code != 0 {
		t.Fatal(code, out.String())
	}
	if !strings.Contains(r.log.String(), "INSECURE DEV MODE") {
		t.Fatal("missing warning")
	}
}

func TestRunListenError(t *testing.T) {
	cfg, _ := env(t, "")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	s, err := Parse([]string{"--config", cfg, "--insecure-dev", "--listen", ln.Addr().String(), "--no-network-services",
		"--sysfs-root", t.TempDir()}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), s, io.Discard, Hooks{Uevents: noUevents}); err == nil {
		t.Fatal("expected address in use")
	}
	s.LogLevel = "loud"
	if err := Run(context.Background(), s, io.Discard, Hooks{}); err == nil {
		t.Fatal("bad level")
	}
}

func TestDialAddrAndHelpers(t *testing.T) {
	if dialAddr("0.0.0.0:7443") != "127.0.0.1:7443" || dialAddr(":7443") != "127.0.0.1:7443" || dialAddr("192.0.2.1:1") != "192.0.2.1:1" || dialAddr("x") != "x" {
		t.Fatal("dialAddr")
	}
	if !isLoopback("localhost:1") || isLoopback("x") || isLoopback("192.0.2.1:1") {
		t.Fatal("loopback")
	}
	_ = portmgr.ErrNotFound
}
