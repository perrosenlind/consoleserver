package brokerclient

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// fakeBroker speaks the documented /broker/v1 protocol.
type fakeBroker struct {
	t        *testing.T
	mu       sync.Mutex
	calls    []string
	bodies   map[string]json.RawMessage
	streamQ  string
	frames   []contracts.Frame
	holdOpen chan struct{}
	written  chan struct{}
	more     chan contracts.Frame
}

func newFakeBroker(t *testing.T) (*fakeBroker, *Client) {
	fb := &fakeBroker{t: t, bodies: map[string]json.RawMessage{}, holdOpen: make(chan struct{}), written: make(chan struct{}, 1), more: make(chan contracts.Frame, 4)}
	srv := httptest.NewServer(fb)
	t.Cleanup(func() { close(fb.holdOpen); srv.Close() })
	c, err := New(srv.URL, nil, Options{SubscriptionBuffer: 4})
	if err != nil {
		t.Fatal(err)
	}
	return fb, c
}

func (fb *fakeBroker) record(r *http.Request) {
	key := r.Method + " " + r.URL.Path
	b, _ := io.ReadAll(r.Body)
	fb.mu.Lock()
	fb.calls = append(fb.calls, key)
	if len(b) > 0 {
		fb.bodies[key] = b
	}
	fb.mu.Unlock()
}

func (fb *fakeBroker) body(key string) map[string]any {
	fb.mu.Lock()
	defer fb.mu.Unlock()
	var m map[string]any
	_ = json.Unmarshal(fb.bodies[key], &m)
	return m
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (fb *fakeBroker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case strings.HasSuffix(p, "/stream"):
		fb.mu.Lock()
		fb.streamQ = r.URL.RawQuery
		frames := fb.frames
		fb.mu.Unlock()
		if strings.Contains(p, "/missing/") {
			writeJSON(w, 404, map[string]any{"error": contracts.Errf(contracts.ErrNotFound, "no such session")})
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		for _, f := range frames {
			if err := c.Write(r.Context(), websocket.MessageBinary, encodeFrame(fb.t, f)); err != nil {
				return
			}
		}
		fb.written <- struct{}{}
		for {
			select {
			case f := <-fb.more:
				if err := c.Write(r.Context(), websocket.MessageBinary, encodeFrame(fb.t, f)); err != nil {
					return
				}
			case <-fb.holdOpen:
				return
			case <-r.Context().Done():
				return
			}
		}
	}
	fb.record(r)
	switch {
	case r.Method == "GET" && p == "/broker/v1/sessions":
		writeJSON(w, 200, []contracts.Session{{ID: "s1", Kind: contracts.KindSerial}})
	case r.Method == "POST" && p == "/broker/v1/sessions":
		writeJSON(w, 200, contracts.Session{ID: "s2", Kind: contracts.KindSerial, Target: "a1", TXMode: contracts.TXShared})
	case r.Method == "GET" && p == "/broker/v1/sessions/gone":
		writeJSON(w, 404, map[string]any{"error": map[string]any{"code": "not_found", "message": "session gone", "details": map[string]any{"id": "gone"}}})
	case r.Method == "GET" && p == "/broker/v1/sessions/plain500":
		http.Error(w, "boom", 500)
	case r.Method == "GET" && p == "/broker/v1/sessions/plain503":
		w.WriteHeader(503)
	case strings.HasSuffix(p, "/config-lock") && r.Method == "POST":
		writeJSON(w, 200, contracts.Lease{Holder: "c1", TTL: contracts.Duration(30 * time.Second)})
	case strings.HasSuffix(p, "/config-lock") && r.Method == "PUT":
		writeJSON(w, 409, map[string]any{"error": contracts.Errf(contracts.ErrLocked, "held by c9")})
	case strings.HasSuffix(p, "/bookmarks"):
		writeJSON(w, 200, contracts.Bookmark{ID: "b1", Comment: "x"})
	case strings.HasSuffix(p, "/log"):
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "log:"+r.URL.RawQuery)
	case strings.HasSuffix(p, "/port-state"):
		writeJSON(w, 200, map[string]any{"settings": contracts.DefaultSerialSettings(), "lines": contracts.ModemLines{DTR: true, RTS: true}})
	case p == "/broker/v1/approvals":
		if r.URL.Query().Get("state") != "pending" || r.URL.Query().Get("limit") != "256" {
			writeJSON(w, 400, map[string]any{"error": contracts.Errf(contracts.ErrInvalid, "query")})
			return
		}
		writeJSON(w, 200, contracts.Page[contracts.Approval]{Items: []contracts.Approval{{ID: "ba1", SessionID: "s1", State: contracts.ApprovalPending}}})
	case p == "/broker/v1/health":
		writeJSON(w, 200, contracts.Health{Component: "broker", Status: "ok"})
	default:
		w.WriteHeader(204)
	}
}

func TestControlCalls(t *testing.T) {
	fb, c := newFakeBroker(t)
	ctx := context.Background()
	p := contracts.Principal{Name: "anonymous", Source: contracts.SourceREST, ClientID: "c1"}

	ss, err := c.ListSessions(ctx)
	if err != nil || len(ss) != 1 || ss[0].ID != "s1" {
		t.Fatalf("list: %v %v", ss, err)
	}
	s, err := c.OpenSession(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: "a1", Principal: p})
	if err != nil || s.ID != "s2" {
		t.Fatalf("open: %v %v", s, err)
	}
	if b := fb.body("POST /broker/v1/sessions"); b["target"] != "a1" || b["principal"].(map[string]any)["client_id"] != "c1" {
		t.Fatalf("open body: %v", b)
	}
	if err := c.Send(ctx, "s2", contracts.TXRequest{Data: []byte("hi"), Principal: p}); err != nil {
		t.Fatal(err)
	}
	if b := fb.body("POST /broker/v1/sessions/s2/input"); b["data"] != "aGk=" {
		t.Fatalf("input body: %v", b)
	}
	l, err := c.AcquireConfigLock(ctx, "s2", p, 45*time.Second)
	if err != nil || l.Holder != "c1" {
		t.Fatalf("acquire: %v %v", l, err)
	}
	if b := fb.body("POST /broker/v1/sessions/s2/config-lock"); b["ttl"] != "45s" {
		t.Fatalf("acquire body: %v", b)
	}
	_, err = c.HeartbeatConfigLock(ctx, "s2", p)
	if !IsCode(err, contracts.ErrLocked) {
		t.Fatalf("heartbeat err: %v", err)
	}
	if err := c.SendBreak(ctx, "s2", 250*time.Millisecond, p); err != nil {
		t.Fatal(err)
	}
	if b := fb.body("POST /broker/v1/sessions/s2/break"); b["duration"] != "250ms" {
		t.Fatalf("break body: %v", b)
	}
	if err := c.SetTXMode(ctx, "s2", contracts.TXExclusive, "c1", p); err != nil {
		t.Fatal(err)
	}
	if b := fb.body("PUT /broker/v1/sessions/s2/tx-mode"); b["mode"] != "exclusive" || b["owner"] != "c1" {
		t.Fatalf("txmode body: %v", b)
	}
	for _, f := range []func() error{
		func() error { return c.CloseSession(ctx, "s2", p) },
		func() error { return c.Resize(ctx, "s2", 80, 24) },
		func() error { return c.ReleaseConfigLock(ctx, "s2", p) },
		func() error { return c.ForceReleaseConfigLock(ctx, "s2", p) },
		func() error { _, err := c.ForceTakeoverConfigLock(ctx, "s2", p, 0); return err },
		func() error { return c.ApplySettings(ctx, "s2", contracts.DefaultSerialSettings(), p) },
		func() error { return c.SetLines(ctx, "s2", contracts.ModemLines{DTR: true}, p) },
		func() error { return c.SetLogging(ctx, "s2", true, p) },
		func() error { _, err := c.AddBookmark(ctx, "s2", "x", p); return err },
		func() error { _, err := c.Health(ctx); return err },
	} {
		if err := f(); err != nil {
			t.Fatal(err)
		}
	}
	if b := fb.body("PUT /broker/v1/sessions/s2/settings"); b["settings"].(map[string]any)["baud"] != float64(9600) {
		t.Fatalf("settings body: %v", b)
	}
	if b := fb.body("POST /broker/v1/sessions/s2/resize"); b["cols"] != float64(80) {
		t.Fatalf("resize body: %v", b)
	}
	if b := fb.body("DELETE /broker/v1/sessions/s2/config-lock"); b["principal"] == nil {
		t.Fatalf("release body: %v", b)
	}
}

func TestPolicyAndPortState(t *testing.T) {
	fb, c := newFakeBroker(t)
	ctx := context.Background()
	st, l, err := c.PortState(ctx, "s1")
	if err != nil || !l.DTR || !l.RTS || st.Baud != 9600 {
		t.Fatal(st, l, err)
	}
	if as, err := c.ListApprovals(ctx, contracts.ApprovalPending); err != nil || len(as) != 1 || as[0].ID != "ba1" {
		t.Fatal(as, err)
	}
	if err := c.ReloadPolicy(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.DecideApproval(ctx, "s1", "ap1", "approved"); err != nil {
		t.Fatal(err)
	}
	if b := fb.body("POST /broker/v1/sessions/s1/approvals/ap1"); b["decision"] != "approved" {
		t.Fatalf("decision body: %v (calls %v)", b, fb.calls)
	}
	fb.mu.Lock()
	defer fb.mu.Unlock()
	found := false
	for _, k := range fb.calls {
		if k == "POST /broker/v1/policy/reload" {
			found = true
		}
	}
	if !found {
		t.Fatal(fb.calls)
	}
}

func TestErrorMapping(t *testing.T) {
	_, c := newFakeBroker(t)
	ctx := context.Background()
	_, err := c.GetSession(ctx, "gone")
	ce, ok := err.(*contracts.Error)
	if !ok || ce.Code != contracts.ErrNotFound || ce.Message != "session gone" || ce.Details["id"] != "gone" {
		t.Fatalf("envelope not mapped: %#v", err)
	}
	if _, err := c.GetSession(ctx, "plain500"); !IsCode(err, contracts.ErrInternal) {
		t.Fatalf("500: %v", err)
	}
	if _, err := c.GetSession(ctx, "plain503"); !IsCode(err, contracts.ErrUnavailable) {
		t.Fatalf("503: %v", err)
	}
	dead, _ := New("http://127.0.0.1:1", nil, Options{})
	if _, err := dead.ListSessions(ctx); !IsCode(err, contracts.ErrUnavailable) {
		t.Fatalf("unreachable: %v", err)
	}
	if _, err := c.Attach(ctx, "missing", contracts.Principal{}, 0, false); !IsCode(err, contracts.ErrNotFound) {
		t.Fatalf("attach 404: %v", err)
	}
}

func TestExportLog(t *testing.T) {
	_, c := newFakeBroker(t)
	from := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	rc, ct, err := c.ExportLog(context.Background(), "s1", from, time.Time{}, "text")
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, _ := io.ReadAll(rc)
	if ct != "text/plain" || !strings.Contains(string(b), "from=2026-01-02T03%3A04%3A05Z") || !strings.Contains(string(b), "format=text") {
		t.Fatalf("export: %q %q", ct, b)
	}
}

func TestAttachStream(t *testing.T) {
	fb, c := newFakeBroker(t)
	fb.frames = []contracts.Frame{
		{Seq: 11, TS: 1, Dir: contracts.DirRX, Data: []byte("hello")},
		{Seq: 12, TS: 2, Dir: contracts.DirTX, Source: contracts.SourceWeb, Client: "w1", Data: []byte("x")},
		{Seq: 13, TS: 3, Dir: contracts.DirEvent, Event: &contracts.SessionEvent{Type: contracts.EvBookmark}},
	}
	p := contracts.Principal{Name: "anonymous", Source: contracts.SourceMCP, ClientID: "m1"}
	sub, err := c.Attach(context.Background(), "s1", p, 10, true)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	for i, want := range fb.frames {
		select {
		case f := <-sub.Frames():
			if f.Seq != want.Seq || f.Dir != want.Dir || string(f.Data) != string(want.Data) {
				t.Fatalf("frame %d: %+v", i, f)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timeout")
		}
	}
	fb.mu.Lock()
	q := fb.streamQ
	fb.mu.Unlock()
	for _, s := range []string{"from_seq=10", "client_id=m1", "source=MCP", "interactive=1"} {
		if !strings.Contains(q, s) {
			t.Fatalf("stream query %q missing %q", q, s)
		}
	}
	done := make(chan struct{})
	go func() { _ = sub.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("close hung")
	}
	if _, ok := <-sub.Frames(); ok {
		t.Fatal("frames channel not closed")
	}
}

// A consumer that never reads must not stall the reader; it sees a gap.
func TestAttachSlowConsumerGap(t *testing.T) {
	fb, c := newFakeBroker(t)
	for i := 1; i <= 50; i++ {
		fb.frames = append(fb.frames, contracts.Frame{Seq: uint64(i), Dir: contracts.DirRX, Data: []byte("x")})
	}
	sub, err := c.Attach(context.Background(), "s1", contracts.Principal{}, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()
	select {
	case <-fb.written: // all 50 written: the reader consumed them without blocking
	case <-time.After(3 * time.Second):
		t.Fatal("broker writes stalled: reader blocked on consumer")
	}
	time.Sleep(50 * time.Millisecond) // let the reader decode the last messages
	next := func() contracts.Frame {
		select {
		case f := <-sub.Frames():
			return f
		case <-time.After(3 * time.Second):
			t.Fatal("timeout")
		}
		return contracts.Frame{}
	}
	for i := 1; i <= 4; i++ {
		if f := next(); f.Seq != uint64(i) {
			t.Fatalf("frame %d: %+v", i, f)
		}
	}
	fb.more <- contracts.Frame{Seq: 51, Dir: contracts.DirRX, Data: []byte("y")}
	gap := next()
	if gap.Dir != contracts.DirEvent || gap.Event.Type != contracts.EvGap || gap.Event.Count != 46 || gap.Seq != 50 {
		t.Fatalf("expected gap of 46 at seq 50, got %+v %+v", gap, gap.Event)
	}
	if gap.Event.Data["from_seq"] != uint64(5) || gap.Event.Data["to_seq"] != uint64(50) {
		t.Fatalf("gap range %+v", gap.Event.Data)
	}
	if f := next(); f.Seq != 51 {
		t.Fatalf("after gap: %+v", f)
	}
}
