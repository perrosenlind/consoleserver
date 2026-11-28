package ws

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/perrosenlind/consoleserver/internal/app/api/apitest"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func setup(t *testing.T, opts Options) (*apitest.FakeBroker, *httptest.Server) {
	fb := apitest.NewFakeBroker()
	mux := http.NewServeMux()
	mux.Handle("GET /api/v1/sessions/{id}/stream", New(fb, opts))
	srv := httptest.NewServer(authz.Middleware(mux))
	t.Cleanup(srv.Close)
	return fb, srv
}

func dial(t *testing.T, srv *httptest.Server, path string) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	return c
}

func read(t *testing.T, c *websocket.Conn) ServerMsg {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, b, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var m ServerMsg
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// readUntil skips messages until one of type typ arrives.
func readUntil(t *testing.T, c *websocket.Conn, typ string) ServerMsg {
	t.Helper()
	for i := 0; i < 100; i++ {
		if m := read(t, c); m.T == typ {
			return m
		}
	}
	t.Fatalf("no %q message", typ)
	return ServerMsg{}
}

func send(t *testing.T, c *websocket.Conn, v any) {
	t.Helper()
	b, _ := json.Marshal(v)
	if err := c.Write(context.Background(), websocket.MessageText, b); err != nil {
		t.Fatal(err)
	}
}

func TestStreamProtocol(t *testing.T) {
	fb, srv := setup(t, Options{})
	sid := fb.AddSession(contracts.KindShell, "local")
	_ = fb.EmitRX(sid, "old")
	c := dial(t, srv, "/api/v1/sessions/"+sid+"/stream?client_id=tab-1")
	hello := read(t, c)
	if hello.T != "hello" || hello.Session == nil || hello.Session.ID != sid || hello.HeadSeq == nil || *hello.HeadSeq != 1 {
		t.Fatalf("hello %+v", hello)
	}
	if s, _ := fb.GetSession(context.Background(), sid); len(s.Clients) != 1 || s.Clients[0].Source != contracts.SourceWeb || s.Clients[0].ClientID != "tab-1" || !s.Clients[0].Interactive {
		t.Fatalf("attachment %+v", s.Clients)
	}

	_ = fb.EmitRX(sid, "hello world")
	m := read(t, c)
	if m.T != "rx" || string(m.D) != "hello world" || m.Seq != 2 || m.TS == 0 {
		t.Fatalf("rx %+v", m)
	}

	send(t, c, ClientMsg{T: "in", D: base64.StdEncoding.EncodeToString([]byte("ls\r")), BID: "b-1"})
	m = read(t, c)
	if m.T != "tx" || string(m.D) != "ls\r" || m.Src != contracts.SourceWeb || m.CID != "tab-1" {
		t.Fatalf("tx %+v", m)
	}
	if txs := fb.TXRequests(); len(txs) != 1 || txs[0].BroadcastID != "b-1" {
		t.Fatalf("broadcast id not forwarded: %+v", txs)
	}

	send(t, c, ClientMsg{T: "resize", Cols: 132, Rows: 43})
	send(t, c, ClientMsg{T: "ping"})
	if m := read(t, c); m.T != "pong" {
		t.Fatalf("pong %+v", m)
	}
	if s, _ := fb.GetSession(context.Background(), sid); s.Cols != 132 || s.Rows != 43 {
		t.Fatalf("resize not applied: %+v", s)
	}

	for _, bad := range []any{
		ClientMsg{T: "in", D: "***"},
		ClientMsg{T: "in", D: "eA==", BID: strings.Repeat("b", 200)},
		ClientMsg{T: "in", D: base64.StdEncoding.EncodeToString(make([]byte, 70<<10))},
		ClientMsg{T: "resize", Cols: 0, Rows: 1},
		ClientMsg{T: "dance"},
		"not an object",
	} {
		send(t, c, bad)
		if m := read(t, c); m.T != "error" || m.Error.Code != contracts.ErrInvalid {
			t.Fatalf("%v: %+v", bad, m)
		}
	}
	// empty input is ignored silently
	send(t, c, ClientMsg{T: "in", D: ""})
	// binary messages are rejected
	_ = c.Write(context.Background(), websocket.MessageBinary, []byte{1})
	if m := read(t, c); m.T != "error" {
		t.Fatalf("binary: %+v", m)
	}

	// broker errors (tx_denied) are reported, not fatal
	_ = fb.SetTXMode(context.Background(), sid, contracts.TXReadOnly, "", contracts.Principal{})
	read(t, c) // mode-changed event
	send(t, c, ClientMsg{T: "in", D: base64.StdEncoding.EncodeToString([]byte("x"))})
	if m := read(t, c); m.T != "error" || m.Error.Code != contracts.ErrTXDenied {
		t.Fatalf("tx denied %+v", m)
	}
	_ = fb.SetTXMode(context.Background(), sid, contracts.TXShared, "", contracts.Principal{})
	if m := read(t, c); m.T != "ev" || m.Ev.Type != contracts.EvModeChanged {
		t.Fatalf("event %+v", m)
	}
	send(t, c, ClientMsg{T: "resize", Cols: 80, Rows: 24})

	// closing the session ends the stream cleanly
	_ = fb.CloseSession(context.Background(), sid, contracts.Principal{})
	if m := readUntil(t, c, "ev"); m.Ev.Type != contracts.EvClosed {
		t.Fatalf("closed ev %+v", m)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Control replies (pong/error) travel on a separate queue from data
	// frames, so one may still arrive after the closed event: drain them
	// (bounded) before checking the close status.
	var err error
	for i := 0; i < 16; i++ {
		var b []byte
		if _, b, err = c.Read(ctx); err != nil {
			break
		}
		var m ServerMsg
		_ = json.Unmarshal(b, &m)
		if m.T == "rx" || m.T == "tx" {
			t.Fatalf("data after close: %+v", m)
		}
	}
	if websocket.CloseStatus(err) != websocket.StatusNormalClosure {
		t.Fatalf("close status: %v", err)
	}
}

func TestStreamResumeFromSeq(t *testing.T) {
	fb, srv := setup(t, Options{})
	sid := fb.AddSession(contracts.KindShell, "local")
	for _, s := range []string{"a", "b", "c"} {
		_ = fb.EmitRX(sid, s)
	}
	c := dial(t, srv, "/api/v1/sessions/"+sid+"/stream?from_seq=1")
	read(t, c) // hello
	if m := read(t, c); string(m.D) != "b" || m.Seq != 2 {
		t.Fatalf("%+v", m)
	}
	if m := read(t, c); string(m.D) != "c" {
		t.Fatalf("%+v", m)
	}
}

func TestStreamRejections(t *testing.T) {
	denied := authz.Func(func(p contracts.Principal, action, res string) error {
		if res == "session:secret" {
			return errors.New("no")
		}
		if res == "session:forbidden" {
			return contracts.Errf(contracts.ErrForbidden, "nope")
		}
		return nil
	})
	fb, srv := setup(t, Options{Authz: denied})
	sid := fb.AddSession(contracts.KindShell, "local")
	cases := []struct {
		path   string
		status int
	}{
		{"/api/v1/sessions/missing/stream", 404},
		{"/api/v1/sessions/" + sid + "/stream?from_seq=x", 400},
		{"/api/v1/sessions/secret/stream", 403},
		{"/api/v1/sessions/forbidden/stream", 403},
	}
	for _, c := range cases {
		_, resp, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http")+c.path, nil)
		if err == nil || resp == nil || resp.StatusCode != c.status {
			t.Fatalf("%s: %v %v", c.path, err, resp)
		}
	}
	// cross-origin upgrade refused (CSRF / DNS rebinding protection)
	_, resp, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http")+"/api/v1/sessions/"+sid+"/stream",
		&websocket.DialOptions{HTTPHeader: http.Header{"Origin": {"http://evil.example"}}})
	if err == nil || resp.StatusCode != 403 {
		t.Fatalf("cross origin: %v", err)
	}
	// attach failure after upgrade is reported as an error message
	fb.Fail = func(m string) error {
		if m == "Attach" {
			return contracts.Errf(contracts.ErrResourceLimit, "too many subscribers")
		}
		return nil
	}
	c := dial(t, srv, "/api/v1/sessions/"+sid+"/stream")
	if m := read(t, c); m.T != "error" || m.Error.Code != contracts.ErrResourceLimit {
		t.Fatalf("%+v", m)
	}
}

func TestPingHeartbeatsLock(t *testing.T) {
	fb, srv := setup(t, Options{})
	sid := fb.AddSession(contracts.KindSerial, "a1")
	countHB := func() int {
		n := 0
		for _, c := range fb.Calls() {
			if c == "HeartbeatConfigLock" {
				n++
			}
		}
		return n
	}
	c := dial(t, srv, "/api/v1/sessions/"+sid+"/stream?client_id=locker")
	read(t, c)
	send(t, c, ClientMsg{T: "ping"})
	readUntil(t, c, "pong")
	if n := countHB(); n != 0 {
		t.Fatalf("heartbeat without lock: %d", n)
	}
	// acquire via REST-equivalent call with the same client id
	if _, err := fb.AcquireConfigLock(context.Background(), sid, contracts.Principal{ClientID: "locker"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	readUntil(t, c, "ev") // lock_changed resets the hint
	send(t, c, ClientMsg{T: "ping"})
	readUntil(t, c, "pong")
	waitFor(t, func() bool { return countHB() == 1 })
	send(t, c, ClientMsg{T: "ping"})
	readUntil(t, c, "pong")
	waitFor(t, func() bool { return countHB() >= 2 })

	// someone else takes over: heartbeat fails, hint flips to not-held
	_, _ = fb.ForceTakeoverConfigLock(context.Background(), sid, contracts.Principal{ClientID: "other"}, time.Minute)
	readUntil(t, c, "ev")
	send(t, c, ClientMsg{T: "ping"})
	readUntil(t, c, "pong")
	before := countHB()
	send(t, c, ClientMsg{T: "ping"})
	readUntil(t, c, "pong")
	time.Sleep(50 * time.Millisecond)
	if countHB() != before {
		t.Fatal("kept heartbeating a lock it does not hold")
	}
}

func TestHelloShowsHeldLock(t *testing.T) {
	fb, srv := setup(t, Options{})
	sid := fb.AddSession(contracts.KindSerial, "a1")
	_, _ = fb.AcquireConfigLock(context.Background(), sid, contracts.Principal{ClientID: "me"}, time.Minute)
	c := dial(t, srv, "/api/v1/sessions/"+sid+"/stream?client_id=me")
	if h := read(t, c); h.Session.ConfigLock == nil || h.Session.ConfigLock.Holder != "me" {
		t.Fatalf("%+v", h)
	}
	send(t, c, ClientMsg{T: "ping"})
	readUntil(t, c, "pong")
	waitFor(t, func() bool { return slices.Contains(fb.Calls(), "HeartbeatConfigLock") })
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

// chanSub is a Subscription the test controls.
type chanSub struct{ ch chan contracts.Frame }

func (s chanSub) Frames() <-chan contracts.Frame { return s.ch }
func (s chanSub) Close() error                   { return nil }

// A browser whose writes block must not stall the broker subscription: the
// pump keeps draining into the bounded queue, drops the overflow, and the
// client later receives one gap event with the exact count.
func TestSlowClientDropsWithGap(t *testing.T) {
	h := New(apitest.NewFakeBroker(), Options{QueueSize: 4})
	sub := chanSub{ch: make(chan contracts.Frame)} // unbuffered: a blocked pump blocks the producer
	br := newBridge(h, "s", contracts.Principal{ClientID: "slow"}, sub)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go br.pump(ctx)

	unblock := make(chan struct{})
	var mu sync.Mutex
	var written []ServerMsg
	write := func(ctx context.Context, b []byte) error {
		<-unblock // the browser is not reading
		var m ServerMsg
		_ = json.Unmarshal(b, &m)
		mu.Lock()
		written = append(written, m)
		mu.Unlock()
		return nil
	}
	go func() { _ = br.writeLoop(ctx, write) }()

	const n = 1000
	payload := strings.Repeat("x", 1024)
	for i := 1; i <= n; i++ {
		select {
		case sub.ch <- contracts.Frame{Seq: uint64(i), Dir: contracts.DirRX, Data: []byte(payload)}:
		case <-time.After(2 * time.Second):
			t.Fatalf("producer blocked at frame %d: pump is stuck behind the browser", i)
		}
	}
	if br.dropped.Load() == 0 {
		t.Fatal("nothing dropped")
	}
	close(unblock)
	// One more frame after the browser catches up triggers the gap report.
	waitFor(t, func() bool { return len(br.out) == 0 })
	sub.ch <- contracts.Frame{Seq: n + 1, Dir: contracts.DirRX, Data: []byte("tail")}
	waitFor(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(written) > 0 && string(written[len(written)-1].D) == "tail"
	})
	mu.Lock()
	defer mu.Unlock()
	// If the writer goroutine frees a queue slot mid-stream, the bridge
	// legitimately reports drops in more than one gap event; account for all.
	var gap *ServerMsg
	var delivered, lost uint64
	seen := map[uint64]bool{}
	for i := range written {
		if written[i].T == "ev" {
			gap = &written[i]
			if gap.Ev != nil {
				lost += gap.Ev.Count
			}
		} else {
			delivered++
			seen[written[i].Seq] = true
		}
	}
	// The gap reports the seq of the last dropped frame. Which frame that is
	// depends on when the writer goroutine first takes from the queue (it may
	// free a slot just before frame n arrives), so derive it from what was
	// actually delivered instead of assuming frame n was dropped.
	var lastDropped uint64
	for s := uint64(1); s <= n; s++ {
		if !seen[s] {
			lastDropped = s
		}
	}
	if gap == nil || gap.Ev.Type != contracts.EvGap || gap.Ev.Message != "websocket client too slow" {
		t.Fatalf("no gap event in %d messages", len(written))
	}
	if delivered+lost != n+1 {
		t.Fatalf("delivered %d + lost %d != %d", delivered, lost, n+1)
	}
	if lastDropped == 0 || gap.Seq != lastDropped {
		t.Fatalf("gap seq %d, last dropped frame %d", gap.Seq, lastDropped)
	}
}

func TestWriteLoopErrorAndCtl(t *testing.T) {
	h := New(apitest.NewFakeBroker(), Options{QueueSize: 1})
	br := newBridge(h, "s", contracts.Principal{}, chanSub{ch: make(chan contracts.Frame)})
	for i := 0; i < 20; i++ {
		br.sendCtl(ServerMsg{T: "pong"}) // never blocks, drops beyond capacity
	}
	boom := errors.New("boom")
	if err := br.writeLoop(context.Background(), func(context.Context, []byte) error { return boom }); err != boom {
		t.Fatal(err)
	}
	br.out <- []byte("{}")
	for len(br.ctl) > 0 {
		<-br.ctl
	}
	if err := br.writeLoop(context.Background(), func(context.Context, []byte) error { return boom }); err != boom {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := br.writeLoop(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(br.out)
	if err := br.writeLoop(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
}

func TestFrameMsgAndPrincipal(t *testing.T) {
	if m := FrameMsg(contracts.Frame{Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: "x"}}); m.T != "ev" || m.Ev == nil {
		t.Fatal(m)
	}
	r := httptest.NewRequest("GET", "/x?client_id=bad%20id", nil)
	r.Header.Set(authz.HeaderClientID, "hdr-id")
	if p := principal(r); p.ClientID != "hdr-id" || p.Source != contracts.SourceWeb {
		t.Fatalf("%+v", p)
	}
	r = httptest.NewRequest("GET", "/x", nil)
	r = r.WithContext(authz.WithPrincipal(r.Context(), contracts.Principal{Name: "anonymous", Source: contracts.SourceREST}))
	if p := principal(r); !strings.HasPrefix(p.ClientID, "c-") || p.Source != contracts.SourceWeb {
		t.Fatalf("%+v", p)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("mustJSON did not panic")
		}
	}()
	mustJSON(func() {})
}
