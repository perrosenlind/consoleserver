package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/perrosenlind/consoleserver/internal/broker/api"
	"github.com/perrosenlind/consoleserver/internal/broker/backend/fake"
	"github.com/perrosenlind/consoleserver/internal/broker/logwriter"
	"github.com/perrosenlind/consoleserver/internal/broker/session"
	"github.com/perrosenlind/consoleserver/internal/broker/wire"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	os.Exit(m.Run())
}

const adapter = "FT000001"

type env struct {
	srv  *httptest.Server
	m    *session.Manager
	fb   *fake.Backend
	dir  string
	auth func(*http.Request) error
}

func setup(t *testing.T) *env {
	t.Helper()
	e := &env{fb: fake.New(), dir: t.TempDir()}
	e.fb.AddPort(adapter)
	e.m = session.New(session.Config{
		Backend: e.fb,
		Logs: func(sid, key string, over func(uint64)) (session.LogSink, error) {
			return logwriter.New(logwriter.Options{Dir: e.dir, LogKey: key, SessionID: sid, OnOverflow: over, FlushInterval: 10 * time.Millisecond})
		},
		Filters: []session.TXFilter{session.TXFilterFunc(func(ctx context.Context, s session.SessionInfo, r contracts.TXRequest) (session.Decision, error) {
			switch string(r.Data) {
			case "reboot\n":
				return session.Decision{Action: session.Block, RuleID: "no-reboot", Reason: "reboot is blocked"}, nil
			case "erase\n":
				return session.Decision{Action: session.NeedsApproval, RuleID: "erase", ApprovalID: "ap_1"}, nil
			}
			return session.Decision{Action: session.Allow}, nil
		})},
	})
	t.Cleanup(func() { e.m.Shutdown(context.Background()) })
	s := api.New(e.m, api.Options{
		Version: "test",
		Authorizer: func(r *http.Request) error {
			if e.auth != nil {
				return e.auth(r)
			}
			return nil
		},
		Logs: &api.LogExporter{Dir: e.dir, Lookup: e.m.SessionRecord},
	})
	e.srv = httptest.NewServer(s.Handler())
	t.Cleanup(e.srv.Close)
	t.Cleanup(s.Close)
	return e
}

func (e *env) call(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var r io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		r = strings.NewReader(b)
	default:
		data, _ := json.Marshal(b)
		r = bytes.NewReader(data)
	}
	req, _ := http.NewRequest(method, e.srv.URL+"/broker/v1"+path, r)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func errCode(t *testing.T, data []byte) contracts.ErrorCode {
	t.Helper()
	var env struct{ Error contracts.Error }
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatalf("not an envelope: %s", data)
	}
	return env.Error.Code
}

var pr = contracts.Principal{Name: "anonymous", Source: contracts.SourceWeb, ClientID: "c1"}

func TestRoutes(t *testing.T) {
	e := setup(t)
	st, body := e.call(t, "GET", "/health", nil)
	if st != 200 || !strings.Contains(string(body), `"broker"`) {
		t.Fatal(st, string(body))
	}
	st, body = e.call(t, "GET", "/sessions", nil)
	if st != 200 || !strings.Contains(string(body), `"items":[]`) {
		t.Fatal(st, string(body))
	}
	st, body = e.call(t, "POST", "/sessions", contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter, Principal: pr})
	if st != 200 {
		t.Fatal(st, string(body))
	}
	var s contracts.Session
	json.Unmarshal(body, &s)
	id := "/sessions/" + s.ID
	if st, _ := e.call(t, "GET", id, nil); st != 200 {
		t.Fatal("get", st)
	}
	type tc struct {
		method, path string
		body         any
		status       int
		code         contracts.ErrorCode
	}
	settings := contracts.SerialSettings{Baud: 115200, DataBits: 8, Parity: contracts.ParityNone, StopBits: 1, Flow: contracts.FlowNone}
	cases := []tc{
		{"POST", id + "/input", contracts.TXRequest{Data: []byte("show ver\n"), Principal: pr}, 204, ""},
		{"POST", id + "/input", contracts.TXRequest{Data: []byte("reboot\n"), Principal: pr}, 403, contracts.ErrRiskBlocked},
		{"POST", id + "/input", contracts.TXRequest{Data: []byte("erase\n"), Principal: pr}, 202, contracts.ErrApprovalRequired},
		{"POST", id + "/resize", map[string]int{"cols": 100, "rows": 30}, 204, ""},
		{"POST", id + "/resize", map[string]int{"cols": 0, "rows": 30}, 400, contracts.ErrInvalid},
		{"PUT", id + "/settings", map[string]any{"settings": settings, "principal": pr}, 409, contracts.ErrLocked},
		{"POST", id + "/config-lock", map[string]any{"principal": pr, "ttl": "10s"}, 200, ""},
		{"POST", id + "/config-lock", map[string]any{"principal": contracts.Principal{ClientID: "c2"}}, 409, contracts.ErrLocked},
		{"PUT", id + "/config-lock", map[string]any{"principal": pr}, 200, ""},
		{"PUT", id + "/settings", map[string]any{"settings": settings, "principal": pr}, 204, ""},
		{"PUT", id + "/lines", map[string]any{"lines": contracts.ModemLines{DTR: true}, "principal": pr}, 204, ""},
		{"GET", id + "/port-state", nil, 200, ""},
		{"DELETE", id + "/config-lock", map[string]any{"principal": pr}, 204, ""},
		{"POST", id + "/config-lock/force-takeover", map[string]any{"principal": pr, "ttl": "5s"}, 200, ""},
		{"POST", id + "/config-lock/force-release", map[string]any{"principal": pr}, 204, ""},
		{"POST", id + "/config-lock/force-release", map[string]any{"principal": pr}, 409, contracts.ErrConflict},
		{"POST", id + "/break", map[string]any{"duration": "100ms", "principal": pr}, 204, ""},
		{"PUT", id + "/logging", map[string]any{"mode": "off", "principal": pr}, 204, ""},
		{"PUT", id + "/logging", map[string]any{"mode": "sometimes", "principal": pr}, 400, contracts.ErrInvalid},
		{"PUT", id + "/logging", map[string]any{"principal": pr}, 400, contracts.ErrInvalid},
		{"PUT", id + "/logging", map[string]any{"mode": "auto", "principal": pr}, 204, ""},
		{"PUT", id + "/logging", map[string]any{"enabled": true, "principal": pr}, 204, ""},
		{"POST", id + "/bookmarks", map[string]any{"comment": "here", "principal": pr}, 201, ""},
		{"GET", id + "/bookmarks", nil, 200, ""},
		{"PUT", id + "/tx-mode", map[string]any{"mode": "exclusive", "owner": "c9", "principal": pr}, 204, ""},
		{"POST", id + "/input", contracts.TXRequest{Data: []byte("x"), Principal: pr}, 409, contracts.ErrTXDenied},
		{"PUT", id + "/tx-mode", map[string]any{"mode": "bogus", "principal": pr}, 400, contracts.ErrInvalid},
		{"PUT", id + "/tx-mode", map[string]any{"mode": "shared", "principal": pr}, 204, ""},
		{"POST", id + "/input", "{not json", 400, contracts.ErrInvalid},
		{"GET", "/sessions/nope", nil, 404, contracts.ErrNotFound},
		{"POST", "/sessions", contracts.OpenSessionRequest{Kind: "bogus"}, 400, contracts.ErrInvalid},
		{"GET", id + "/log?from=bad", nil, 400, contracts.ErrInvalid},
		{"GET", id + "/log?to=bad", nil, 400, contracts.ErrInvalid},
		{"GET", id + "/log?tz=Nowhere/Nope", nil, 400, contracts.ErrInvalid},
		{"GET", id + "/log?format=xml", nil, 400, contracts.ErrInvalid},
		{"GET", "/sessions/nope/log", nil, 404, contracts.ErrNotFound},
		{"GET", id + "/stream?from_seq=x", nil, 400, contracts.ErrInvalid},
		{"GET", "/sessions/nope/stream", nil, 404, contracts.ErrNotFound},
	}
	for _, c := range cases {
		st, body := e.call(t, c.method, c.path, c.body)
		if st != c.status {
			t.Errorf("%s %s: status %d want %d (%s)", c.method, c.path, st, c.status, body)
			continue
		}
		if c.code != "" && errCode(t, body) != c.code {
			t.Errorf("%s %s: code %s want %s", c.method, c.path, errCode(t, body), c.code)
		}
	}
	if string(e.fb.TX(adapter)) != "show ver\n" {
		t.Fatalf("tx %q", e.fb.TX(adapter))
	}
	// Log export (logging was enabled above).
	e.fb.InjectRX(adapter, []byte("FGT # \n"))
	time.Sleep(50 * time.Millisecond)
	for _, f := range []string{"text&timestamps=1&tz=Europe/Stockholm&include_tx=1&include_events=true", "raw", "csl"} {
		e.m.SetLogging(context.Background(), s.ID, false, pr) // close → flush
		e.m.SetLogging(context.Background(), s.ID, true, pr)
		st, body := e.call(t, "GET", id+"/log?format="+f, nil)
		if st != 200 {
			t.Fatalf("log %s: %d %s", f, st, body)
		}
		if f == "raw" && !strings.Contains(string(body), "FGT # ") {
			t.Fatalf("raw log %q", body)
		}
	}
	// Empty range still answers 200.
	if st, _ := e.call(t, "GET", id+"/log?from=2000-01-01T00:00:00Z&to=2000-01-02T00:00:00Z", nil); st != 200 {
		t.Fatal("empty range", st)
	}
	if st, _ := e.call(t, "DELETE", id, map[string]any{"principal": pr}); st != 204 {
		t.Fatal("delete", st)
	}
	// Closed session: log still exportable via the store record.
	if st, body := e.call(t, "GET", id+"/log?format=raw", nil); st != 200 || !strings.Contains(string(body), "FGT") {
		t.Fatalf("log after close: %d %s", st, body)
	}
}

func TestAuthorizer(t *testing.T) {
	e := setup(t)
	e.auth = func(r *http.Request) error { return errors.New("peer is not app") }
	st, body := e.call(t, "GET", "/sessions", nil)
	if st != 403 || errCode(t, body) != contracts.ErrForbidden {
		t.Fatal(st, string(body))
	}
	e.auth = func(r *http.Request) error { return contracts.Errf(contracts.ErrUnavailable, "pki not ready") }
	if st, _ := e.call(t, "GET", "/sessions", nil); st != 503 {
		t.Fatal(st)
	}
}

type bare struct{ contracts.Broker }

func TestOptionalEndpointsUnavailable(t *testing.T) {
	m := session.New(session.Config{})
	defer m.Shutdown(context.Background())
	srv := httptest.NewServer(api.New(bare{m}, api.Options{}).Handler())
	defer srv.Close()
	for _, p := range []string{"/bookmarks", "/port-state", "/log"} {
		resp, _ := http.Get(srv.URL + "/broker/v1/sessions/x" + p)
		resp.Body.Close()
		if resp.StatusCode != 404 {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	// Oversized body.
	big := strings.Repeat("a", 2<<20)
	resp, _ := http.Post(srv.URL+"/broker/v1/sessions", "application/json", strings.NewReader(big))
	resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatal("oversized body", resp.StatusCode)
	}
}

func TestStatusMapping(t *testing.T) {
	cases := map[contracts.ErrorCode]int{
		contracts.ErrNotFound: 404, contracts.ErrInvalid: 400, contracts.ErrConflict: 409, contracts.ErrLocked: 409,
		contracts.ErrTXDenied: 409, contracts.ErrRiskBlocked: 403, contracts.ErrForbidden: 403, contracts.ErrApprovalRequired: 202,
		contracts.ErrResourceLimit: 429, contracts.ErrUnavailable: 503, contracts.ErrInternal: 500, "other": 500,
	}
	for c, s := range cases {
		if api.StatusFor(c) != s {
			t.Errorf("%s → %d", c, api.StatusFor(c))
		}
	}
	back := map[int]contracts.ErrorCode{404: contracts.ErrNotFound, 400: contracts.ErrInvalid, 409: contracts.ErrConflict, 403: contracts.ErrForbidden,
		401: contracts.ErrForbidden, 202: contracts.ErrApprovalRequired, 429: contracts.ErrResourceLimit, 503: contracts.ErrUnavailable,
		502: contracts.ErrUnavailable, 504: contracts.ErrUnavailable, 500: contracts.ErrInternal}
	for s, c := range back {
		if api.CodeForStatus(s) != c {
			t.Errorf("%d → %s", s, api.CodeForStatus(s))
		}
	}
	if api.AsError(context.Canceled).Code != contracts.ErrUnavailable || api.AsError(errors.New("x")).Code != contracts.ErrInternal {
		t.Fatal("AsError")
	}
}

func TestStreamWebSocket(t *testing.T) {
	e := setup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, _ := e.m.OpenSession(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter})
	e.fb.InjectRX(adapter, []byte("boot\n"))
	sess, _ := e.m.Session(s.ID)
	deadline := time.Now().Add(testutil.Timeout(t))
	for sess.Ring().HeadSeq() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	url := strings.Replace(e.srv.URL, "http", "ws", 1) + "/broker/v1/sessions/" + s.ID + "/stream?from_seq=0&client_id=ws1&source=WEB&interactive=1"
	// from_seq=0 is live; replay explicitly from the first frame instead.
	url = strings.Replace(url, "from_seq=0", "from_seq=0", 1)
	c, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	read := func(pred func(contracts.Frame) bool) contracts.Frame {
		for {
			typ, data, err := c.Read(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if typ != websocket.MessageBinary {
				t.Fatal("text message")
			}
			f, err := wire.DecodeFrame(data)
			if err != nil {
				t.Fatal(err)
			}
			if pred(f) {
				return f
			}
		}
	}
	read(func(f contracts.Frame) bool { return f.Dir == contracts.DirEvent && f.Event.Type == contracts.EvAttach })
	e.fb.InjectRX(adapter, []byte("login:"))
	// The WEB interactive attach replayed the ring first ("boot\n").
	if f := read(func(f contracts.Frame) bool { return f.Dir == contracts.DirRX && string(f.Data) == "login:" }); f.Seq == 0 {
		t.Fatalf("%+v", f)
	}
	c.Write(ctx, websocket.MessageText, []byte("ignored"))
	c.Write(ctx, websocket.MessageBinary, []byte("admin\r"))
	f := read(func(f contracts.Frame) bool { return f.Dir == contracts.DirTX })
	if string(f.Data) != "admin\r" || f.Source != contracts.SourceWeb || f.Client != "ws1" {
		t.Fatalf("tx echo %+v", f)
	}
	snap, _ := e.m.GetSession(ctx, s.ID)
	if !snap.Logging || len(snap.Clients) != 1 || !snap.Clients[0].Interactive {
		t.Fatalf("snapshot %+v", snap)
	}
	// Rejected TX produces an unsequenced tx_rejected event.
	e.m.SetTXMode(ctx, s.ID, contracts.TXReadOnly, "", pr)
	c.Write(ctx, websocket.MessageBinary, []byte("x"))
	rej := read(func(f contracts.Frame) bool { return f.Dir == contracts.DirEvent && f.Event.Type == wire.EvTXRejected })
	if rej.Seq != 0 || rej.Event.Data["code"] != string(contracts.ErrTXDenied) {
		t.Fatalf("rejected %+v", rej)
	}
	// Session close ends the stream.
	e.m.CloseSession(ctx, s.ID, pr)
	for {
		if _, _, err := c.Read(ctx); err != nil {
			if websocket.CloseStatus(err) != websocket.StatusNormalClosure {
				t.Fatalf("close status %v", err)
			}
			break
		}
	}
}

// Regression: a request still running after the shutdown grace period
// made Serve (and the broker's Run) fail with "context deadline exceeded".
func TestServeShutdownGraceForcesClose(t *testing.T) {
	m := session.New(session.Config{})
	defer m.Shutdown(context.Background())
	release := make(chan struct{})
	started := make(chan struct{})
	s := api.New(m, api.Options{ShutdownGrace: 50 * time.Millisecond, Register: func(mux *http.ServeMux) {
		mux.HandleFunc("GET /slow", func(w http.ResponseWriter, r *http.Request) {
			close(started)
			<-release
		})
	}})
	defer close(release)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln, nil) }()
	go func() {
		resp, err := http.Get("http://" + ln.Addr().String() + "/slow")
		if err == nil {
			resp.Body.Close()
		}
	}()
	testutil.Recv(t, "slow request running", started)
	cancel()
	if err := testutil.Recv(t, "serve returned", done); err != nil {
		t.Fatalf("forced close must not be an error: %v", err)
	}
}

func TestServeAndShutdownClosesStreams(t *testing.T) {
	fb := fake.New()
	fb.AddPort(adapter)
	m := session.New(session.Config{Backend: fb})
	defer m.Shutdown(context.Background())
	s := api.New(m, api.Options{})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln, nil) }()
	sess, _ := m.OpenSession(context.Background(), contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: adapter})
	dctx, dcancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer dcancel()
	c, _, err := websocket.Dial(dctx, "ws://"+ln.Addr().String()+"/broker/v1/sessions/"+sess.ID+"/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	for {
		if _, _, err := c.Read(dctx); err != nil {
			break
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Serve returns the listener error when it fails.
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	ln2.Close()
	if err := api.New(m, api.Options{}).Serve(context.Background(), ln2, nil); err == nil {
		t.Fatal("want error on closed listener")
	}
}
