//go:build linux || darwin

package brokerd_test

// End-to-end: a real csd-agent (agentd) whose only serial adapter is the
// slave side of a pty pair behind a fake sysfs tree, a real csd-broker
// (brokerd) and the app's broker client, all in-process over mTLS with a
// temporary CA. The test plays the attached equipment on the pty master.

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/creack/pty"

	"github.com/perrosenlind/consoleserver/internal/agent/agentd"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/agent/portmgr"
	"github.com/perrosenlind/consoleserver/internal/agent/serialport"
	"github.com/perrosenlind/consoleserver/internal/agent/system"
	"github.com/perrosenlind/consoleserver/internal/app/brokerclient"
	"github.com/perrosenlind/consoleserver/internal/broker/backend/agentclient"
	"github.com/perrosenlind/consoleserver/internal/broker/brokerd"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
	"github.com/perrosenlind/consoleserver/internal/pki"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

const ftdiKey = "usb-serial:0403:6001:FT000001"

// fakeSysfs materialises one FTDI FT232R (fake serial FT000001) as ttyUSB0.
func fakeSysfs(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	usb := "devices/platform/soc/3f980000.usb/usb1/1-1"
	ifc := usb + "/1-1:1.0"
	files := map[string]string{
		usb + "/idVendor": "0403", usb + "/idProduct": "6001", usb + "/serial": "FT000001",
		usb + "/manufacturer": "FTDI", usb + "/product": "FT232R USB UART", usb + "/busnum": "1",
		ifc + "/bInterfaceNumber": "00",
	}
	for p, c := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(at, target string) {
		full := filepath.Join(root, at)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(filepath.Dir(full), filepath.Join(root, target))
		if err := os.Symlink(rel, full); err != nil {
			t.Fatal(err)
		}
	}
	ttyDir := ifc + "/ttyUSB0/tty/ttyUSB0"
	if err := os.MkdirAll(filepath.Join(root, ttyDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "bus/usb/drivers/ftdi_sio"), 0o755); err != nil {
		t.Fatal(err)
	}
	link(ifc+"/driver", "bus/usb/drivers/ftdi_sio")
	link("class/tty/ttyUSB0", ttyDir)
	link(ttyDir+"/device", ifc+"/ttyUSB0")
	return root
}

type proc struct {
	addr   string
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

func (p *proc) stop(t *testing.T) {
	t.Helper()
	p.cancel()
	select {
	case <-p.done:
		if p.err != nil {
			t.Fatal(p.err)
		}
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("did not stop")
	}
}

func launch(t *testing.T, name string, run func(ctx context.Context, ready func(string)) error) *proc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	p := &proc{cancel: cancel, done: make(chan struct{})}
	ready := make(chan string, 1)
	go func() { p.err = run(ctx, func(a string) { ready <- a }); close(p.done) }()
	select {
	case p.addr = <-ready:
	case <-p.done:
		t.Fatalf("%s: %v", name, p.err)
	case <-time.After(testutil.Timeout(t)):
		t.Fatalf("%s did not start", name)
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-p.done:
		case <-time.After(testutil.Timeout(t)):
		}
	})
	return p
}

// equipment reads everything the pty master receives.
type equipment struct {
	m   *os.File
	mu  sync.Mutex
	buf bytes.Buffer
}

func (e *equipment) run() {
	b := make([]byte, 1024)
	for {
		n, err := e.m.Read(b)
		if n > 0 {
			e.mu.Lock()
			e.buf.Write(b[:n])
			e.mu.Unlock()
		}
		if err != nil {
			return
		}
	}
}

func (e *equipment) got() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.buf.String()
}

func agentRX(ctx context.Context, ag *agentclient.Client) uint64 {
	ports, err := ag.ListPorts(ctx)
	if err != nil {
		return 0
	}
	var n uint64
	for _, pi := range ports {
		n += pi.RXBytes
	}
	return n
}

func eventuallyE(t *testing.T, what string, f func() bool) {
	t.Helper()
	testutil.Eventually(t, what, f)
}

func collectRX(t *testing.T, sub contracts.Subscription, want string) {
	t.Helper()
	var acc strings.Builder
	timeout := time.After(testutil.Timeout(t))
	for !strings.Contains(acc.String(), want) {
		select {
		case f, ok := <-sub.Frames():
			if !ok {
				t.Fatalf("subscription closed; have %q", acc.String())
			}
			if f.Dir == contracts.DirRX {
				acc.Write(f.Data)
			}
		case <-timeout:
			t.Fatalf("timeout waiting for %q; have %q", want, acc.String())
		}
	}
}

func TestEndToEnd(t *testing.T) {
	m, slave, err := pty.Open()
	if err != nil {
		t.Skip("no pty available:", err)
	}
	slavePath := slave.Name()
	slave.Close()
	defer m.Close()
	eq := &equipment{m: m} // reads start once the agent holds the slave open

	state := t.TempDir()
	for _, k := range []string{"CSD_CONFIG", "CSD_STATE_DIR", "CSD_LOG_LEVEL", "NOTIFY_SOCKET", "WATCHDOG_USEC"} {
		t.Setenv(k, "")
	}
	ca, err := pki.InitCA(state, pki.CAOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{"agent", "broker", "app"} {
		if _, err := ca.IssueToDisk(c, pki.IssueOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	cfgPath := filepath.Join(t.TempDir(), "csd.yaml")
	if err := os.WriteFile(cfgPath, []byte("state_dir: "+state+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := io.Discard
	if os.Getenv("CSD_E2E_DEBUG") != "" {
		logs = os.Stderr
	}

	// --- agent ---
	as, err := agentd.Parse([]string{"--config", cfgPath, "--listen", "127.0.0.1:0", "--sysfs-root", fakeSysfs(t), "--dev-root", t.TempDir(),
		"--proc-root", t.TempDir(), "--no-network-services", "--rescan", "200ms"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	as.RunDir = t.TempDir() // never /run/csd on the host
	agent := launch(t, "agent", func(ctx context.Context, ready func(string)) error {
		return agentd.Run(ctx, as, logs, agentd.Hooks{
			Opener: func(dev string, s contracts.SerialSettings) (portmgr.Conn, error) {
				if filepath.Base(dev) != "ttyUSB0" {
					return nil, os.ErrNotExist
				}
				return serialport.Open(slavePath, s)
			},
			Uevents: func(ctx context.Context) (<-chan struct{}, error) { return make(chan struct{}), nil },
			// No real commands or host files from the system service.
			SystemDeps: system.Deps{Runner: systest.NewRunner(), FS: systest.NewFS(), Clock: systest.NewClock(),
				LockHeld: func(string) (bool, error) { return false, nil }},
			Ready: ready,
		})
	})

	// --- broker ---
	bs, err := brokerd.Parse([]string{"--config", cfgPath, "--listen", "127.0.0.1:0", "--agent-url", "https://" + agent.addr}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	startBroker := func() *proc {
		return launch(t, "broker", func(ctx context.Context, ready func(string)) error {
			return brokerd.Run(ctx, bs, logs, brokerd.Hooks{Ready: ready, ReconcileEvery: 100 * time.Millisecond, SyncWait: time.Second})
		})
	}
	broker := startBroker()
	appRot, err := pki.NewRotator(pki.RotatorOptions{StateDir: state, Component: "app"})
	if err != nil {
		t.Fatal(err)
	}
	client := func(addr string) *brokerclient.Client {
		c, err := brokerclient.New("https://"+addr, appRot.ClientTLSConfig("broker"),
			brokerclient.Options{RequestTimeout: testutil.Timeout(t), DialTimeout: testutil.Timeout(t)})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	bc := client(broker.addr)
	ctx := context.Background()

	// Hotplug sync: the adapter appears unconfigured as CONSOLE-01.
	d, err := db.Open(ctx, db.Options{DSN: filepath.Join(state, "db", "csd.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var adapter contracts.Adapter
	eventuallyE(t, "adapter in DB", func() bool {
		adapter, err = d.Adapters().GetByKey(ctx, ftdiKey)
		return err == nil && adapter.Name == "CONSOLE-01" && adapter.State == contracts.AdapterPresent
	})

	web := contracts.Principal{Name: "anonymous", Source: contracts.SourceWeb, ClientID: "tab1"}
	rest := contracts.Principal{Name: "anonymous", Source: contracts.SourceREST, ClientID: "cli1"}
	sess, err := bc.OpenSession(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter.ID, Principal: web})
	if err != nil {
		t.Fatal(err)
	}

	// RX from the equipment reaches an interactive web attachment.
	// (An interactive WEB attach at from_seq 0 replays the ring tail, so
	// output written right after the attach is not missed.)
	sub, err := bc.Attach(ctx, sess.ID, web, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Write([]byte("Router login: ")); err != nil {
		t.Fatal(err)
	}
	collectRX(t, sub, "Router login: ")
	go eq.run()

	// TX reaches the equipment.
	if err := bc.Send(ctx, sess.ID, contracts.TXRequest{Data: []byte("show version\r"), Principal: rest}); err != nil {
		t.Fatal(err)
	}
	eventuallyE(t, "tx on the wire", func() bool { return strings.Contains(eq.got(), "show version") })

	// Config lock: only the holder may change settings.
	if _, err := bc.AcquireConfigLock(ctx, sess.ID, web, 0); err != nil {
		t.Fatal(err)
	}
	st := contracts.DefaultSerialSettings()
	st.Baud = 115200
	if err := bc.ApplySettings(ctx, sess.ID, st, rest); err == nil {
		t.Fatal("settings without the lock must fail")
	}
	if err := bc.ApplySettings(ctx, sess.ID, st, web); err != nil {
		t.Fatal(err)
	}
	if err := bc.ReleaseConfigLock(ctx, sess.ID, web); err != nil {
		t.Fatal(err)
	}
	_ = sub.Close()

	// Background logging (set by the app in the DB) writes the session log.
	bg := true
	if _, err := d.Adapters().UpdateConfig(ctx, adapter.ID, db.AdapterConfig{BackgroundLog: &bg}); err != nil {
		t.Fatal(err)
	}
	eventuallyE(t, "logging on", func() bool {
		s, err := bc.GetSession(ctx, sess.ID)
		return err == nil && s.Logging
	})
	_, _ = m.Write([]byte("\r\nlogged-line\r\n"))
	dayDir := filepath.Join(state, "logs", adapter.ID, time.Now().UTC().Format(time.DateOnly))
	eventuallyE(t, "log file", func() bool {
		b, err := os.ReadFile(filepath.Join(dayDir, sess.ID+".csl"))
		return err == nil && bytes.Contains(b, []byte("logged-line"))
	})
	before, _ := bc.GetSession(ctx, sess.ID)

	// Broker restart: output produced while it is down is not lost.
	broker.stop(t)
	brot, err := pki.NewRotator(pki.RotatorOptions{StateDir: state, Component: "broker"})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := agentclient.New("https://"+agent.addr, brot.ClientTLSConfig(pki.IdentityAgent))
	if err != nil {
		t.Fatal(err)
	}
	rxBefore := agentRX(ctx, ag)
	_, _ = m.Write([]byte("while-broker-down"))
	eventuallyE(t, "agent ring took the output", func() bool { return agentRX(ctx, ag) >= rxBefore+uint64(len("while-broker-down")) })
	broker = startBroker()
	bc = client(broker.addr)
	var after contracts.Session
	eventuallyE(t, "session restored", func() bool {
		after, err = bc.GetSession(ctx, sess.ID)
		return err == nil && after.State != contracts.SessionClosed
	})
	// The cursor persisted at the clean stop carries the real agent's ring
	// epoch (X-CSD-Ring-Epoch reached the broker's agent client).
	var cur struct {
		Epoch string `json:"epoch"`
		Seq   uint64 `json:"seq"`
	}
	if err := d.Settings().Get(ctx, "broker.agent_cursor/"+ftdiKey, &cur); err != nil || cur.Epoch == "" || cur.Seq == 0 {
		t.Fatalf("persisted cursor %+v %v", cur, err)
	}
	if !after.Logging {
		t.Fatal("background logging must resume after restart")
	}
	sub2, err := bc.Attach(ctx, sess.ID, contracts.Principal{Name: "mcp", Source: contracts.SourceMCP, ClientID: "m"}, contracts.SeqFromTail, false)
	if err != nil {
		t.Fatal(err)
	}
	defer sub2.Close()
	collectRX(t, sub2, "while-broker-down")
	eventuallyE(t, "seq monotonic", func() bool {
		s, err := bc.GetSession(ctx, sess.ID)
		return err == nil && s.HeadSeq > before.HeadSeq
	})
	// And the restored session keeps logging to the same adapter directory.
	eventuallyE(t, "logged after restart", func() bool {
		b, err := os.ReadFile(filepath.Join(dayDir, sess.ID+".csl"))
		return err == nil && bytes.Contains(b, []byte("while-broker-down"))
	})
	broker.stop(t)
	agent.stop(t)
}
