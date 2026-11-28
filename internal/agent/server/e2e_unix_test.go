//go:build linux || darwin

package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/creack/pty"

	"github.com/perrosenlind/consoleserver/internal/agent/events"
	"github.com/perrosenlind/consoleserver/internal/agent/portmgr"
	"github.com/perrosenlind/consoleserver/internal/agent/ptyhost"
	"github.com/perrosenlind/consoleserver/internal/agent/serialport"
	"github.com/perrosenlind/consoleserver/internal/agent/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

const testKey = "usb-serial:0403:6001:FT000001"

// ptyRig wires a port manager whose only "adapter" is the slave side of a pty
// pair; the test plays the attached equipment on the master side.
type ptyRig struct {
	master *os.File
	ports  *portmgr.Manager
	url    string
	srv    *Server
}

func newPtyRig(t *testing.T, o Options) *ptyRig {
	t.Helper()
	m, s, err := pty.Open()
	if err != nil {
		t.Skip("no pty available:", err)
	}
	slave := s.Name()
	s.Close() // serialport opens it by path
	t.Cleanup(func() { m.Close() })
	ports := portmgr.New(portmgr.Options{
		Logger: quiet(),
		Opener: func(dev string, set contracts.SerialSettings) (portmgr.Conn, error) { return serialport.Open(dev, set) },
		Resolver: func(key string) (string, contracts.AdapterIdentity, bool) {
			if key != testKey {
				return "", contracts.AdapterIdentity{}, false
			}
			return slave, contracts.AdapterIdentity{Key: key, VendorID: "0403", ProductID: "6001", SerialNumber: "FT000001"}, true
		},
	})
	t.Cleanup(ports.CloseAll)
	o.Ports = ports
	srv, hs := newTestServer(t, o)
	return &ptyRig{master: m, ports: ports, url: hs.URL, srv: srv}
}

func (r *ptyRig) portURL() string { return r.url + "/agent/v1/serial/ports/" + testKey }

func dial(t *testing.T, url string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, resp, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(url, "http"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if resp.Header.Get("X-CSD-Ring-Epoch") == "" {
		t.Fatal("missing epoch header")
	}
	t.Cleanup(func() { c.CloseNow() })
	return c
}

// readFrames reads until pred is satisfied by the accumulated frames.
func readFrames(t *testing.T, c *websocket.Conn, pred func([]wire.Frame) bool) []wire.Frame {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var fs []wire.Frame
	for !pred(fs) {
		typ, b, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("ws read: %v (have %d frames)", err, len(fs))
		}
		if typ != websocket.MessageBinary {
			t.Fatal("non-binary frame")
		}
		f, err := wire.Decode(b)
		if err != nil {
			t.Fatal(err)
		}
		fs = append(fs, f)
	}
	return fs
}

func payload(fs []wire.Frame, typ byte) string {
	var b strings.Builder
	for _, f := range fs {
		if f.Type == typ {
			b.Write(f.Payload)
		}
	}
	return b.String()
}

func readMaster(t *testing.T, m *os.File, want string) {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		var acc strings.Builder
		buf := make([]byte, 256)
		for !strings.Contains(acc.String(), want) {
			n, err := m.Read(buf)
			if err != nil {
				break
			}
			acc.Write(buf[:n])
		}
		got <- acc.String()
	}()
	select {
	case s := <-got:
		if !strings.Contains(s, want) {
			t.Fatalf("master got %q want %q", s, want)
		}
	case <-time.After(testutil.Timeout(t)):
		t.Fatalf("timeout waiting for %q on master", want)
	}
}

func TestPtyEndToEnd(t *testing.T) {
	r := newPtyRig(t, Options{})
	code, b := do(t, "POST", r.portURL()+"/open", `{"settings":{"baud":115200,"data_bits":8,"parity":"none","stop_bits":1,"flow":"none"}}`)
	if code != 200 {
		t.Fatalf("open: %d %s", code, b)
	}
	var pi contracts.PortInfo
	json.Unmarshal(b, &pi)
	if !pi.Open || pi.Settings.Baud != 115200 || pi.Identity.SerialNumber != "FT000001" {
		t.Fatalf("%+v", pi)
	}

	c := dial(t, r.portURL()+"/stream?from_seq=0")
	// equipment -> agent -> stream
	if _, err := r.master.Write([]byte("login: ")); err != nil {
		t.Fatal(err)
	}
	fs := readFrames(t, c, func(f []wire.Frame) bool { return strings.Contains(payload(f, contracts.AgentFrameRX), "login: ") })
	if fs[0].Seq != 1 || fs[0].TS == 0 {
		t.Fatalf("first frame %+v", fs[0])
	}
	// stream TX -> device, echoed in order
	ctx := context.Background()
	for _, s := range []string{"admin", "\r", "show ver", "\r"} {
		if err := c.Write(ctx, websocket.MessageBinary, []byte(s)); err != nil {
			t.Fatal(err)
		}
	}
	readMaster(t, r.master, "admin\rshow ver\r")
	fs = readFrames(t, c, func(f []wire.Frame) bool { return payload(f, contracts.AgentFrameTXEcho) == "admin\rshow ver\r" })

	// info reflects counters and seq bounds
	code, b = do(t, "GET", r.portURL(), "")
	json.Unmarshal(b, &pi)
	if code != 200 || pi.RXBytes != 7 || pi.TXBytes != 15 || pi.HeadSeq < 2 || pi.TailSeq != 1 {
		t.Fatalf("%d %+v", code, pi)
	}
	code, b = do(t, "GET", r.url+"/agent/v1/serial/ports", "")
	var list []contracts.PortInfo
	json.Unmarshal(b, &list)
	if code != 200 || len(list) != 1 || list[0].Key != testKey {
		t.Fatalf("%s", b)
	}

	// resume: a second stream from seq 2 replays history, no gap
	c2 := dial(t, r.portURL()+"/stream?from_seq=2")
	fs2 := readFrames(t, c2, func(f []wire.Frame) bool { return len(f) >= int(pi.HeadSeq-1) })
	if fs2[0].Seq != 2 || fs2[0].Type == contracts.AgentFrameGap {
		t.Fatalf("resume %+v", fs2[0])
	}
	// live-only stream sees only new data
	c3 := dial(t, r.portURL()+"/stream")
	r.master.Write([]byte("#"))
	fs3 := readFrames(t, c3, func(f []wire.Frame) bool { return len(f) >= 1 })
	if fs3[0].Seq != pi.HeadSeq+1 || string(fs3[0].Payload) != "#" {
		t.Fatalf("live %+v", fs3[0])
	}

	// controls
	if code, b := do(t, "PUT", r.portURL()+"/settings", `{"baud":9600,"data_bits":7,"parity":"even","stop_bits":2,"flow":"rtscts"}`); code != 200 {
		t.Fatalf("settings %d %s", code, b)
	}
	if code, _ := do(t, "PUT", r.portURL()+"/settings", `{"baud":9600,"flow":"dtrdsr"}`); code != 400 {
		t.Fatalf("dtrdsr: %d", code)
	}
	// ptys may not support modem ioctls; must be 200 or a clean error envelope
	if code, b := do(t, "PUT", r.portURL()+"/lines", `{"dtr":true,"rts":false}`); code != 200 && errCode(t, b) == "" {
		t.Fatal(code)
	}
	if code, b := do(t, "POST", r.portURL()+"/break", `{"duration":"10ms"}`); code != 204 && errCode(t, b) == "" {
		t.Fatal(code)
	}
	if code, _ := do(t, "POST", r.portURL()+"/break", `{"duration":"1h"}`); code != 400 {
		t.Fatal(code)
	}
	if code, _ := do(t, "GET", r.portURL()+"/stream?from_seq=x", ""); code != 400 {
		t.Fatal(code)
	}
	// idempotent open
	if code, _ := do(t, "POST", r.portURL()+"/open", ``); code != 200 {
		t.Fatal(code)
	}

	// close ends streams with a normal closure
	if code, _ := do(t, "POST", r.portURL()+"/close", ""); code != 204 {
		t.Fatal(code)
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		_, _, err := c.Read(rctx)
		if err != nil {
			if websocket.CloseStatus(err) != websocket.StatusNormalClosure {
				t.Fatalf("close status: %v", err)
			}
			break
		}
	}
}

func TestStreamLimitsAndProtocolErrors(t *testing.T) {
	r := newPtyRig(t, Options{MaxStreams: 1, MaxTXMessage: 16})
	if code, b := do(t, "POST", r.portURL()+"/open", ``); code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	c := dial(t, r.portURL()+"/stream")
	ctx := context.Background()
	if code, b := do(t, "GET", r.portURL()+"/stream", ""); code != 429 || errCode(t, b) != contracts.ErrResourceLimit {
		t.Fatalf("limit: %d", code)
	}
	if err := c.Write(ctx, websocket.MessageText, []byte("hi")); err != nil {
		t.Fatal(err)
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, _, err := c.Read(rctx)
	if websocket.CloseStatus(err) != websocket.StatusUnsupportedData {
		t.Fatalf("text frame: %v", err)
	}
	// slot released after the stream ends
	deadline := time.Now().Add(testutil.Timeout(t))
	var c2 *websocket.Conn
	for time.Now().Before(deadline) {
		dctx, dc := context.WithTimeout(ctx, time.Second)
		cc, _, err := websocket.Dial(dctx, "ws"+strings.TrimPrefix(r.portURL()+"/stream", "http"), nil)
		dc()
		if err == nil {
			c2 = cc
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if c2 == nil {
		t.Fatal("stream slot not released")
	}
	defer c2.CloseNow()
	// oversize TX message closes the stream
	if err := c2.Write(ctx, websocket.MessageBinary, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	_, _, err = c2.Read(rctx)
	if websocket.CloseStatus(err) != websocket.StatusMessageTooBig {
		t.Fatalf("oversize: %v", err)
	}
}

func TestLocalShellThroughServer(t *testing.T) {
	ports := portmgr.New(portmgr.Options{Logger: quiet()})
	t.Cleanup(ports.CloseAll)
	host := ptyhost.New(ptyhost.Config{RunAsCurrentUser: true, AllowRoot: os.Getuid() == 0, Shell: "/bin/sh"}, ports, quiet())
	_, hs := newTestServer(t, Options{Ports: ports, PTY: host})
	code, b := do(t, "POST", hs.URL+"/agent/v1/pty", `{"cols":80,"rows":24}`)
	if code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	var pi contracts.PortInfo
	json.Unmarshal(b, &pi)
	purl := hs.URL + "/agent/v1/serial/ports/" + pi.Key
	c := dial(t, purl+"/stream?from_seq=0")
	if err := c.Write(context.Background(), websocket.MessageBinary, []byte("echo csd-$((6*7))\n")); err != nil {
		t.Fatal(err)
	}
	readFrames(t, c, func(f []wire.Frame) bool { return strings.Contains(payload(f, contracts.AgentFrameRX), "csd-42") })
	if code, _ := do(t, "POST", hs.URL+"/agent/v1/pty/"+pi.Key+"/resize", `{"cols":100,"rows":40}`); code != 204 {
		t.Fatal(code)
	}
	if code, _ := do(t, "POST", hs.URL+"/agent/v1/pty/"+pi.Key+"/resize", `{"cols":0,"rows":40}`); code != 400 {
		t.Fatal(code)
	}
	if code, _ := do(t, "DELETE", hs.URL+"/agent/v1/pty/"+pi.Key, ``); code != 204 {
		t.Fatal(code)
	}
}

func selfSigned(t *testing.T) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agent"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestServeTLS(t *testing.T) {
	ports := portmgr.New(portmgr.Options{Logger: quiet()})
	defer ports.CloseAll()
	cert := selfSigned(t)
	s := New(Options{Ports: ports, Events: events.New(4), Logger: quiet(),
		TLS: &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}})
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	pool := x509.NewCertPool()
	leaf, _ := x509.ParseCertificate(cert.Certificate[0])
	pool.AddCert(leaf)
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, err := cl.Get("https://" + ln.Addr().String() + "/agent/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.TLS == nil {
		t.Fatal("tls health")
	}
	cancel()
	if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
		t.Fatal(err)
	}
}
