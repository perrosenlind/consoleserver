package server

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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/events"
	"github.com/perrosenlind/consoleserver/internal/agent/health"
	"github.com/perrosenlind/consoleserver/internal/agent/portmgr"
	"github.com/perrosenlind/consoleserver/internal/agent/ptyhost"
	"github.com/perrosenlind/consoleserver/internal/agent/serialport"
	"github.com/perrosenlind/consoleserver/internal/agent/usb"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

type fakeUSB struct {
	mu         sync.Mutex
	identified []string
	checkErr   error
}

func (f *fakeUSB) Topology() contracts.USBNode {
	return contracts.USBNode{Kind: "root", Children: []contracts.USBNode{{Kind: "hub", Path: "usb1", Bus: 1}}}
}
func (f *fakeUSB) CheckIdentify(path string) error { return f.checkErr }
func (f *fakeUSB) Identify(ctx context.Context, path string, d time.Duration) error {
	f.mu.Lock()
	f.identified = append(f.identified, fmt.Sprintf("%s/%v", path, d))
	f.mu.Unlock()
	return nil
}

type fakeHealth struct{}

func (fakeHealth) Status() (string, map[string]string) {
	return "degraded", map[string]string{"undervoltage": "active"}
}
func (fakeHealth) Latest() health.Snapshot { return health.Snapshot{CPUPercent: 12.5} }

type fakePTY struct{}

func (fakePTY) Open(req contracts.PTYOpenRequest) (contracts.PortInfo, error) {
	if req.User == "root" {
		return contracts.PortInfo{}, ptyhost.ErrRootRefused
	}
	return contracts.PortInfo{Key: "pty:abc", Open: true}, nil
}
func (fakePTY) Close(string) error { return nil }

func newTestServer(t *testing.T, o Options) (*Server, *httptest.Server) {
	t.Helper()
	if o.Ports == nil {
		o.Ports = portmgr.New(portmgr.Options{Logger: quiet()})
		t.Cleanup(o.Ports.CloseAll)
	}
	if o.Events == nil {
		o.Events = events.New(16)
	}
	o.Logger = quiet()
	s := New(o)
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	return s, hs
}

func do(t *testing.T, method, url, body string) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, url, r)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func errCode(t *testing.T, b []byte) contracts.ErrorCode {
	t.Helper()
	var env struct {
		Error contracts.Error `json:"error"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		t.Fatalf("not an error envelope: %s", b)
	}
	return env.Error.Code
}

func TestHealthEndpoints(t *testing.T) {
	_, hs := newTestServer(t, Options{Version: "1.2.3"})
	code, b := do(t, "GET", hs.URL+"/agent/v1/health", "")
	var h contracts.Health
	json.Unmarshal(b, &h)
	if code != 200 || h.Component != "agent" || h.Status != "ok" || h.Version != "1.2.3" {
		t.Fatalf("%d %s", code, b)
	}
	if code, b := do(t, "GET", hs.URL+"/agent/v1/health/system", ""); code != 503 || errCode(t, b) != contracts.ErrUnavailable {
		t.Fatal(code)
	}
	_, hs2 := newTestServer(t, Options{Health: fakeHealth{}})
	_, b = do(t, "GET", hs2.URL+"/agent/v1/health", "")
	json.Unmarshal(b, &h)
	if h.Status != "degraded" || h.Checks["undervoltage"] != "active" || h.Version != "dev" {
		t.Fatalf("%s", b)
	}
	code, b = do(t, "GET", hs2.URL+"/agent/v1/health/system", "")
	var snap health.Snapshot
	json.Unmarshal(b, &snap)
	if code != 200 || snap.CPUPercent != 12.5 {
		t.Fatalf("%s", b)
	}
}

func TestAuthorizer(t *testing.T) {
	_, hs := newTestServer(t, Options{Authorizer: func(r *http.Request) error {
		switch r.Header.Get("X-Test-Identity") {
		case "broker":
			return nil
		case "app":
			return contracts.Errf(contracts.ErrForbidden, "app may not use serial")
		}
		return errors.New("no client certificate")
	}})
	req, _ := http.NewRequest("GET", hs.URL+"/agent/v1/serial/ports", nil)
	for id, want := range map[string]int{"broker": 200, "app": 403, "": 403} {
		req.Header.Set("X-Test-Identity", id)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%q: %d", id, resp.StatusCode)
		}
		if want == 403 && errCode(t, b) != contracts.ErrForbidden {
			t.Fatalf("%s", b)
		}
	}
}

func TestUSBEndpoints(t *testing.T) {
	_, hsNone := newTestServer(t, Options{})
	if code, _ := do(t, "GET", hsNone.URL+"/agent/v1/usb/topology", ""); code != 503 {
		t.Fatal(code)
	}
	if code, _ := do(t, "POST", hsNone.URL+"/agent/v1/usb/identify", `{"path":"1-1"}`); code != 503 {
		t.Fatal(code)
	}
	u := &fakeUSB{}
	_, hs := newTestServer(t, Options{USB: u})
	code, b := do(t, "GET", hs.URL+"/agent/v1/usb/topology", "")
	var n contracts.USBNode
	json.Unmarshal(b, &n)
	if code != 200 || n.Kind != "root" || n.Children[0].Path != "usb1" {
		t.Fatalf("%s", b)
	}
	code, b = do(t, "POST", hs.URL+"/agent/v1/usb/identify", `{"path":"1-1.4","duration":"5m"}`)
	if code != 202 || !strings.Contains(string(b), `"duration":"1m0s"`) {
		t.Fatalf("%d %s", code, b)
	}
	deadline := time.Now().Add(testutil.Timeout(t))
	for {
		u.mu.Lock()
		n := len(u.identified)
		u.mu.Unlock()
		if n == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	u.mu.Lock()
	if len(u.identified) != 1 || u.identified[0] != "1-1.4/1m0s" {
		t.Fatalf("%v", u.identified)
	}
	u.mu.Unlock()
	for body, want := range map[string]int{`{}`: 400, `{"path":"1-1","duration":"-1s"}`: 400, `nope`: 400} {
		if code, _ := do(t, "POST", hs.URL+"/agent/v1/usb/identify", body); code != want {
			t.Fatalf("%s: %d", body, code)
		}
	}
	u.checkErr = fmt.Errorf("%w: no disable attr", usb.ErrUnavailable)
	if code, b := do(t, "POST", hs.URL+"/agent/v1/usb/identify", `{"path":"1-1.4"}`); code != 503 || errCode(t, b) != contracts.ErrUnavailable {
		t.Fatal(code)
	}
	u.checkErr = usb.ErrNotAdapter
	if code, _ := do(t, "POST", hs.URL+"/agent/v1/usb/identify", `{"path":"1-1.1"}`); code != 400 {
		t.Fatal(code)
	}
}

func TestEventsEndpoint(t *testing.T) {
	ev := events.New(8)
	ev.Emit("adapter.added", "usb-serial:0403:6001:FT000001", nil)
	s, hs := newTestServer(t, Options{Events: ev, MaxLongPolls: 1})
	code, b := do(t, "GET", hs.URL+"/agent/v1/events?since=0", "")
	var evs []contracts.HostEvent
	json.Unmarshal(b, &evs)
	if code != 200 || len(evs) != 1 || evs[0].Type != "adapter.added" {
		t.Fatalf("%s", b)
	}
	// saturate the long-poll limit
	s.polls <- struct{}{}
	if code, b := do(t, "GET", hs.URL+"/agent/v1/events?since=1&wait=10ms", ""); code != 429 || errCode(t, b) != contracts.ErrResourceLimit {
		t.Fatal(code)
	}
	<-s.polls
}

func TestPTYEndpointsWithFake(t *testing.T) {
	_, hsNone := newTestServer(t, Options{})
	if code, _ := do(t, "POST", hsNone.URL+"/agent/v1/pty", `{}`); code != 503 {
		t.Fatal(code)
	}
	_, hs := newTestServer(t, Options{PTY: fakePTY{}})
	if code, b := do(t, "POST", hs.URL+"/agent/v1/pty", `{"cols":80,"rows":24}`); code != 200 || !strings.Contains(string(b), "pty:abc") {
		t.Fatalf("%d %s", code, b)
	}
	if code, b := do(t, "POST", hs.URL+"/agent/v1/pty", `{"user":"root"}`); code != 403 || errCode(t, b) != contracts.ErrForbidden {
		t.Fatal(code)
	}
	if code, _ := do(t, "POST", hs.URL+"/agent/v1/pty", `{bad`); code != 400 {
		t.Fatal(code)
	}
	if code, _ := do(t, "POST", hs.URL+"/agent/v1/pty/pty:nope/resize", `{"cols":1,"rows":1}`); code != 404 {
		t.Fatal(code)
	}
	if code, _ := do(t, "DELETE", hs.URL+"/agent/v1/pty/pty:nope", ``); code != 404 {
		t.Fatal(code)
	}
}

func TestPortErrorsWithoutDevices(t *testing.T) {
	_, hs := newTestServer(t, Options{})
	k := hs.URL + "/agent/v1/serial/ports/usb-serial:0403:6001:FT000001"
	cases := []struct {
		method, url, body string
		want              int
	}{
		{"GET", hs.URL + "/agent/v1/serial/ports", "", 200},
		{"GET", k, "", 404},
		{"POST", k + "/open", `{"settings":{"baud":9600}}`, 404},
		{"POST", k + "/open", `{"settings":{"data_bits":12}}`, 400},
		{"POST", k + "/open", `{bad`, 400},
		{"POST", k + "/close", "", 404},
		{"PUT", k + "/settings", `{"baud":9600}`, 404},
		{"PUT", k + "/settings", ``, 400},
		{"PUT", k + "/lines", `{"dtr":true}`, 404},
		{"POST", k + "/break", `{"duration":"100ms"}`, 404},
		{"POST", k + "/break", `{"duration":"x"}`, 400},
		{"GET", k + "/stream", "", 404},
		{"DELETE", k + "/open", "", 405},
	}
	for _, c := range cases {
		if code, b := do(t, c.method, c.url, c.body); code != c.want {
			t.Errorf("%s %s: %d %s", c.method, c.url, code, b)
		}
	}
}

func TestToError(t *testing.T) {
	cases := []struct {
		err  error
		code contracts.ErrorCode
	}{
		{portmgr.ErrNotFound, contracts.ErrNotFound},
		{fmt.Errorf("x: %w", portmgr.ErrNotOpen), contracts.ErrNotFound},
		{ptyhost.ErrNotFound, contracts.ErrNotFound},
		{portmgr.ErrInvalid, contracts.ErrInvalid},
		{serialport.ErrUnsupported, contracts.ErrInvalid},
		{ptyhost.ErrInvalid, contracts.ErrInvalid},
		{usb.ErrNotAdapter, contracts.ErrInvalid},
		{portmgr.ErrNotPresent, contracts.ErrUnavailable},
		{usb.ErrUnavailable, contracts.ErrUnavailable},
		{usb.ErrBusy, contracts.ErrConflict},
		{ptyhost.ErrRootRefused, contracts.ErrForbidden},
		{ptyhost.ErrUserDenied, contracts.ErrForbidden},
		{ptyhost.ErrLimit, contracts.ErrResourceLimit},
		{errors.New("boom"), contracts.ErrInternal},
		{contracts.Errf(contracts.ErrLocked, "x"), contracts.ErrLocked},
	}
	for _, c := range cases {
		if got := toError(c.err).Code; got != c.code {
			t.Errorf("%v: %s want %s", c.err, got, c.code)
		}
	}
	status := map[contracts.ErrorCode]int{
		contracts.ErrNotFound: 404, contracts.ErrInvalid: 400, contracts.ErrConflict: 409, contracts.ErrLocked: 409,
		contracts.ErrTXDenied: 409, contracts.ErrForbidden: 403, contracts.ErrRiskBlocked: 403,
		contracts.ErrApprovalRequired: 202, contracts.ErrResourceLimit: 429, contracts.ErrUnavailable: 503,
		contracts.ErrInternal: 500,
	}
	for c, want := range status {
		if statusFor(c) != want {
			t.Errorf("%s", c)
		}
	}
}

func TestServeGracefulShutdown(t *testing.T) {
	ports := portmgr.New(portmgr.Options{Logger: quiet()})
	defer ports.CloseAll()
	s := New(Options{Ports: ports, Events: events.New(4), Logger: quiet()})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	url := "http://" + ln.Addr().String()
	// long-poll in flight must be released by shutdown
	pollDone := make(chan struct{})
	go func() {
		resp, err := http.Get(url + "/agent/v1/events?since=0&wait=60s")
		if err == nil {
			resp.Body.Close()
		}
		close(pollDone)
	}()
	time.Sleep(50 * time.Millisecond)
	if code, _ := do(t, "GET", url+"/agent/v1/health", ""); code != 200 {
		t.Fatal(code)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Fatal(err)
		}
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("shutdown hung")
	}
	select {
	case <-pollDone:
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("long-poll not released")
	}
	// Serve returns listener errors
	ln2, _ := net.Listen("tcp", "127.0.0.1:0")
	ln2.Close()
	s2 := New(Options{Ports: ports, Events: events.New(4), Logger: quiet()})
	if err := s2.Serve(context.Background(), ln2); err == nil {
		t.Fatal("expected error on closed listener")
	}
}
