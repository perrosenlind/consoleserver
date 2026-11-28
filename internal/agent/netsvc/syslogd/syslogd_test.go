package syslogd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// loopListener binds every requested address on 127.0.0.1 with an
// ephemeral port and records what was requested.
type loopListener struct {
	mu        sync.Mutex
	requested []string
	failNet   string
}

func (l *loopListener) rec(network, addr string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.requested = append(l.requested, network+" "+addr)
	if l.failNet == network {
		return errors.New("bind: address already in use")
	}
	return nil
}

func (l *loopListener) ListenPacket(ctx context.Context, network, addr string) (net.PacketConn, error) {
	if err := l.rec(network, addr); err != nil {
		return nil, err
	}
	return NetListener{}.ListenPacket(ctx, network, "127.0.0.1:0")
}

func (l *loopListener) Listen(ctx context.Context, network, addr string) (net.Listener, error) {
	if err := l.rec(network, addr); err != nil {
		return nil, err
	}
	return NetListener{}.Listen(ctx, network, "127.0.0.1:0")
}

func (l *loopListener) Requested() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.requested...)
}

type env struct {
	m     *Manager
	ll    *loopListener
	fs    *systest.FS
	store *persist.Store
}

func newEnv(t *testing.T, o Options) *env {
	t.Helper()
	fs := systest.NewFS()
	st, err := persist.Open(fs, persist.DefaultPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	ll := &loopListener{}
	o.Netlink = systest.NewNetlink(
		sys.Link{Name: "eth1", Addrs: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24"), netip.MustParsePrefix("fe80::1/64")}},
		sys.Link{Name: "eth2"},
	)
	o.Store = st
	o.Listener = ll
	o.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	m := NewManager(o)
	t.Cleanup(m.Close)
	return &env{m: m, ll: ll, fs: fs, store: st}
}

func listenAddr(t *testing.T, st ReceiverStatus, proto string) string {
	t.Helper()
	for _, l := range st.Listen {
		if strings.HasPrefix(l, proto+" ") {
			return strings.TrimPrefix(l, proto+" ")
		}
	}
	t.Fatalf("no %s listener in %v", proto, st.Listen)
	return ""
}

func recv(t *testing.T, m *Manager) Message {
	t.Helper()
	select {
	case msg := <-m.Out():
		return msg
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for message")
	}
	return Message{}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func TestNormalize(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    ReceiverConfig
		ok   bool
	}{
		{"defaults", ReceiverConfig{ID: "r1", Interfaces: []string{"eth1", "eth1"}}, true},
		{"bad id", ReceiverConfig{ID: "../x", Interfaces: []string{"eth1"}}, false},
		{"no iface", ReceiverConfig{ID: "r1"}, false},
		{"bad iface", ReceiverConfig{ID: "r1", Interfaces: []string{"eth 1"}}, false},
		{"too many ifaces", ReceiverConfig{ID: "r1", Interfaces: make([]string, MaxInterfaces+1)}, false},
		{"bad port", ReceiverConfig{ID: "r1", Interfaces: []string{"eth1"}, Port: 70000}, false},
		{"neg port", ReceiverConfig{ID: "r1", Interfaces: []string{"eth1"}, Port: -1}, false},
		{"small max", ReceiverConfig{ID: "r1", Interfaces: []string{"eth1"}, MaxMessage: 10}, false},
		{"big max", ReceiverConfig{ID: "r1", Interfaces: []string{"eth1"}, MaxMessage: 70000}, false},
		{"high port tcp", ReceiverConfig{ID: "r1", Interfaces: []string{"eth1"}, Port: DefaultHighPort, TCP: true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := tc.c.Normalize()
			if (err == nil) != tc.ok {
				t.Fatalf("err=%v", err)
			}
			if tc.name == "defaults" && (c.Port != 514 || !c.UDP || c.TCP || c.MaxMessage != DefaultMaxMessage || len(c.Interfaces) != 1) {
				t.Fatalf("%+v", c)
			}
			if tc.name == "high port tcp" && (c.UDP || !c.TCP || c.Port != 5514) {
				t.Fatalf("%+v", c)
			}
		})
	}
}

func TestUDPReceive(t *testing.T) {
	e := newEnv(t, Options{})
	st, err := e.m.Put(ReceiverConfig{ID: "lab", Interfaces: []string{"eth1"}, UDP: true, Persistent: true})
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateRunning || len(st.Listen) != 2 {
		t.Fatalf("%+v", st)
	}
	req := e.ll.Requested()
	if len(req) != 2 || req[0] != "udp 192.0.2.1:514" || req[1] != "udp [fe80::1%eth1]:514" {
		t.Fatalf("requested %v", req)
	}
	c, err := net.Dial("udp", listenAddr(t, st, "udp"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "<34>Oct 11 22:14:15 fw01 su: hello")
	msg := recv(t, e.m)
	if msg.Seq != 1 || msg.Transport != "udp" || msg.Receiver != "lab" || msg.Hostname != "fw01" || msg.Text != "hello" ||
		msg.Received.IsZero() || msg.Received.Location() != time.UTC || !strings.HasPrefix(msg.Remote, "127.0.0.1:") {
		t.Fatalf("%+v", msg)
	}
	// Oversize datagram is counted, not delivered.
	fmt.Fprint(c, strings.Repeat("x", DefaultMaxMessage+1))
	waitFor(t, func() bool { s, _ := e.m.Get("lab"); return s.Stats.Oversize == 1 })
	if sp, ok := e.store.Get(Kind, "lab"); !ok || !sp.Persistent || !strings.Contains(string(sp.Config), `"enabled":true`) {
		t.Fatalf("spec %+v", sp)
	}
}

func TestTCPReceiveFraming(t *testing.T) {
	e := newEnv(t, Options{})
	st, err := e.m.Put(ReceiverConfig{ID: "t", Interfaces: []string{"eth1"}, TCP: true, Port: DefaultHighPort, MaxMessage: 512})
	if err != nil {
		t.Fatal(err)
	}
	if e.ll.Requested()[0] != "tcp 192.0.2.1:5514" {
		t.Fatalf("%v", e.ll.Requested())
	}
	c, err := net.Dial("tcp", listenAddr(t, st, "tcp"))
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(c, "<14>Oct 11 22:14:15 h a: lf-framed\n")
	fmt.Fprint(c, "\n") // empty frame ignored
	m2 := "<14>1 2003-10-11T22:14:15Z h a - - - octet"
	fmt.Fprintf(c, "%d %s", len(m2), m2)
	fmt.Fprintf(c, "%s\n", strings.Repeat("o", 600)) // oversize
	fmt.Fprint(c, "<14>a: after\n")
	for _, want := range []string{"lf-framed", "octet", "after"} {
		if msg := recv(t, e.m); msg.Text != want || msg.Transport != "tcp" {
			t.Fatalf("got %+v want %q", msg, want)
		}
	}
	waitFor(t, func() bool { s, _ := e.m.Get("t"); return s.Stats.Oversize == 1 && s.Stats.TCPConns == 1 })
	// Bad octet frame closes the conn and counts an error.
	fmt.Fprint(c, "12x")
	waitFor(t, func() bool { s, _ := e.m.Get("t"); return s.Stats.Errors == 1 && s.Stats.TCPConns == 0 })
	c.Close()
}

func TestTCPConnLimit(t *testing.T) {
	e := newEnv(t, Options{MaxTCPConns: 1})
	st, err := e.m.Put(ReceiverConfig{ID: "t", Interfaces: []string{"eth1"}, TCP: true})
	if err != nil {
		t.Fatal(err)
	}
	addr := listenAddr(t, st, "tcp")
	c1, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	waitFor(t, func() bool { s, _ := e.m.Get("t"); return s.Stats.TCPConns == 1 })
	c2, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	waitFor(t, func() bool { s, _ := e.m.Get("t"); return s.Stats.TCPRejected == 1 })
	// Stop closes the live connection too.
	if _, err := e.m.Stop("t"); err != nil {
		t.Fatal(err)
	}
	if s, _ := e.m.Get("t"); s.Stats.TCPConns != 0 || s.State != StateStopped {
		t.Fatalf("%+v", s)
	}
}

func TestDropCounting(t *testing.T) {
	e := newEnv(t, Options{OutCap: 2, RingSize: 4})
	st, err := e.m.Put(ReceiverConfig{ID: "d", Interfaces: []string{"eth1"}, TCP: true})
	if err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", listenAddr(t, st, "tcp"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 10; i++ {
		fmt.Fprintf(c, "<14>a: m%d\n", i)
	}
	waitFor(t, func() bool { return e.m.Stats().Received == 10 })
	s := e.m.Stats()
	if s.DroppedOut != 8 || s.OutLen != 2 || s.OutCap != 2 || s.Receivers["d"].Dropped != 8 || s.Receivers["d"].Received != 10 || s.LastSeq != 10 || s.RingSize != 4 {
		t.Fatalf("%+v", s)
	}
	// Ring keeps the newest 4; messages 1..6 were missed.
	p := e.m.Messages(context.Background(), 0, 0, 0)
	if len(p.Items) != 4 || p.Items[0].Seq != 7 || p.NextSeq != 10 || p.Missed != 6 {
		t.Fatalf("%+v", p)
	}
	p = e.m.Messages(context.Background(), 8, 1, 0)
	if len(p.Items) != 1 || p.Items[0].Seq != 9 || p.NextSeq != 9 || p.Missed != 0 {
		t.Fatalf("%+v", p)
	}
	// Cursor from the future (agent restarted) restarts at the tail.
	p = e.m.Messages(context.Background(), 1000, 0, 0)
	if len(p.Items) != 4 {
		t.Fatalf("%+v", p)
	}
}

func TestMessagesLongPoll(t *testing.T) {
	e := newEnv(t, Options{})
	st, err := e.m.Put(ReceiverConfig{ID: "u", Interfaces: []string{"eth1"}})
	if err != nil {
		t.Fatal(err)
	}
	// Timeout with nothing.
	start := time.Now()
	p := e.m.Messages(context.Background(), 0, 10, 30*time.Millisecond)
	if len(p.Items) != 0 || time.Since(start) < 25*time.Millisecond || p.Items == nil {
		t.Fatalf("%+v", p)
	}
	// Context cancel returns promptly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if p := e.m.Messages(ctx, 0, 10, time.Minute); len(p.Items) != 0 {
		t.Fatalf("%+v", p)
	}
	// Wake on arrival.
	done := make(chan MessagePage, 1)
	go func() { done <- e.m.Messages(context.Background(), 0, 10, 5*time.Second) }()
	time.Sleep(20 * time.Millisecond)
	c, _ := net.Dial("udp", listenAddr(t, st, "udp"))
	defer c.Close()
	fmt.Fprint(c, "<14>a: wake")
	select {
	case p := <-done:
		if len(p.Items) != 1 || p.Items[0].Text != "wake" {
			t.Fatalf("%+v", p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("long poll did not wake")
	}
}

func TestLifecycleAndErrors(t *testing.T) {
	e := newEnv(t, Options{})
	if _, err := e.m.Put(ReceiverConfig{ID: "x", Interfaces: []string{"eth9"}}); !isCode(err, contracts.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if _, err := e.m.Put(ReceiverConfig{ID: "x", Interfaces: []string{"eth2"}}); !isCode(err, contracts.ErrInvalid) {
		t.Fatalf("got %v", err)
	}
	if _, err := e.m.Put(ReceiverConfig{ID: ""}); !isCode(err, contracts.ErrInvalid) {
		t.Fatalf("got %v", err)
	}
	// Bind failure -> failed state, unavailable.
	e.ll.failNet = "tcp"
	st, err := e.m.Put(ReceiverConfig{ID: "b", Interfaces: []string{"eth1"}, UDP: true, TCP: true})
	if !isCode(err, contracts.ErrUnavailable) || st.State != StateFailed || st.Error == "" {
		t.Fatalf("%+v %v", st, err)
	}
	e.ll.failNet = ""
	if st, err := e.m.Start("b"); err != nil || st.State != StateRunning {
		t.Fatalf("%+v %v", st, err)
	}
	if st, err := e.m.Start("b"); err != nil || st.State != StateRunning { // idempotent
		t.Fatalf("%+v %v", st, err)
	}
	// Replace keeps counters and restarts.
	if st, err := e.m.Put(ReceiverConfig{ID: "b", Interfaces: []string{"eth1"}}); err != nil || st.State != StateRunning || len(st.Listen) != 2 {
		t.Fatalf("%+v %v", st, err)
	}
	if got := e.m.List(); len(got) != 2 || got[0].Config.ID != "b" || got[1].Config.ID != "x" {
		t.Fatalf("%+v", got)
	}
	st, err = e.m.Stop("b")
	if err != nil || st.State != StateStopped {
		t.Fatal(err)
	}
	if sp, _ := e.store.Get(Kind, "b"); !strings.Contains(string(sp.Config), `"enabled":false`) {
		t.Fatalf("%s", sp.Config)
	}
	if err := e.m.Delete("b"); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.store.Get(Kind, "b"); ok {
		t.Fatal("spec not deleted")
	}
	for _, f := range []func() error{
		func() error { _, err := e.m.Get("nope"); return err },
		func() error { _, err := e.m.Start("nope"); return err },
		func() error { _, err := e.m.Stop("nope"); return err },
		func() error { return e.m.Delete("nope") },
	} {
		if err := f(); !isCode(err, contracts.ErrNotFound) {
			t.Fatalf("got %v", err)
		}
	}
	// Receiver limit.
	for i := len(e.m.List()); i < MaxReceivers; i++ {
		if _, err := e.m.put(ReceiverConfig{ID: fmt.Sprintf("r%d", i), Interfaces: []string{"eth1"}}, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.m.Put(ReceiverConfig{ID: "overflow", Interfaces: []string{"eth1"}}); !isCode(err, contracts.ErrResourceLimit) {
		t.Fatalf("got %v", err)
	}
	// Store failures surface.
	e.fs.FailWrite[persist.DefaultPath] = errors.New("ro")
	if _, err := e.m.Put(ReceiverConfig{ID: "r1", Interfaces: []string{"eth1"}}); err == nil {
		t.Fatal("want store error")
	}
	if _, err := e.m.Start("r2"); err == nil {
		t.Fatal("want store error")
	}
	if _, err := e.m.Stop("r2"); err == nil {
		t.Fatal("want store error")
	}
	// No netlink.
	m2 := NewManager(Options{})
	if _, err := m2.Put(ReceiverConfig{ID: "a", Interfaces: []string{"eth1"}}); !isCode(err, contracts.ErrUnavailable) {
		t.Fatalf("got %v", err)
	}
	if err := m2.Delete("a"); err != nil {
		t.Fatal(err)
	}
}

func isCode(err error, code contracts.ErrorCode) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == code
}

func TestRestorer(t *testing.T) {
	e := newEnv(t, Options{})
	rs := e.m.Restorer()
	ctx := context.Background()
	raw, _ := json.Marshal(stored{Config: ReceiverConfig{ID: "p", Interfaces: []string{"eth1"}, Persistent: true}, Enabled: true})
	if err := rs.Restore(ctx, persist.Spec{Kind: Kind, ID: "p", Persistent: true, Config: raw}); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.m.Get("p"); st.State != StateRunning {
		t.Fatalf("%+v", st)
	}
	raw, _ = json.Marshal(stored{Config: ReceiverConfig{ID: "q", Interfaces: []string{"eth1"}, Persistent: true}, Enabled: false})
	if err := rs.Restore(ctx, persist.Spec{Config: raw}); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.m.Get("q"); st.State != StateStopped {
		t.Fatalf("%+v", st)
	}
	if err := rs.Restore(ctx, persist.Spec{Config: []byte("{")}); err == nil {
		t.Fatal("want error")
	}
	if err := rs.Cleanup(ctx, persist.Spec{}); err != nil {
		t.Fatal(err)
	}
}

func TestHTTP(t *testing.T) {
	defer func(d time.Duration) { MaxWait = d }(MaxWait)
	MaxWait = 20 * time.Millisecond
	e := newEnv(t, Options{})
	mux := http.NewServeMux()
	e.m.Register(mux, httpx.AllowAll)
	do := func(method, path, body string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		return rec
	}
	b := "/agent/v1/services/syslog"
	for _, tc := range []struct {
		method, path, body string
		code               int
		contains           string
	}{
		{"PUT", b + "/receivers/r1", `{"interfaces":["eth1"],"udp":true}`, 200, `"state":"running"`},
		{"PUT", b + "/receivers/r1", `{"id":"other","interfaces":["eth1"]}`, 400, "does not match"},
		{"PUT", b + "/receivers/r1", `{"nope":1}`, 400, "invalid JSON"},
		{"PUT", b + "/receivers/r2", `{"interfaces":["eth9"]}`, 404, "not_found"},
		{"GET", b + "/receivers", "", 200, `"items":[`},
		{"GET", b + "/receivers/r1", "", 200, `"id":"r1"`},
		{"GET", b + "/receivers/zz", "", 404, "not_found"},
		{"POST", b + "/receivers/r1/stop", "", 200, `"state":"stopped"`},
		{"POST", b + "/receivers/r1/start", "", 200, `"state":"running"`},
		{"GET", b + "/stats", "", 200, `"out_cap":1024`},
		{"GET", b + "/messages?since=0&limit=5&wait=1ms", "", 200, `"items":[]`},
		{"GET", b + "/messages?wait=1h", "", 200, `"next_seq":0`},
		{"GET", b + "/messages?since=x", "", 400, "since"},
		{"GET", b + "/messages?limit=-1", "", 400, "limit"},
		{"GET", b + "/messages?wait=bogus", "", 400, "wait"},
		{"DELETE", b + "/receivers/r1", "", 204, ""},
		{"DELETE", b + "/receivers/r1", "", 404, "not_found"},
	} {
		rec := do(tc.method, tc.path, tc.body)
		if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.contains) {
			t.Errorf("%s %s: %d %s", tc.method, tc.path, rec.Code, rec.Body)
		}
	}
	mux2 := http.NewServeMux()
	e.m.Register(mux2, httpx.AuthorizerFunc(func(*http.Request, string) error {
		return contracts.Errf(contracts.ErrForbidden, "only app")
	}))
	rec := httptest.NewRecorder()
	mux2.ServeHTTP(rec, httptest.NewRequest("GET", b+"/stats", nil))
	if rec.Code != 403 {
		t.Fatalf("%d", rec.Code)
	}
}

func TestNetListener(t *testing.T) {
	pc, err := NetListener{}.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc.Close()
	ln, err := NetListener{}.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
}
