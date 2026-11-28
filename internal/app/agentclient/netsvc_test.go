package agentclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type rec struct {
	Method, Path, RawPath, Query string
	Header                       http.Header
	Body                         map[string]any
}

type fakeAgent struct {
	mu   sync.Mutex
	reqs []rec
}

func (f *fakeAgent) last() rec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reqs[len(f.reqs)-1]
}

func (f *fakeAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	b, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(b, &body)
	f.mu.Lock()
	f.reqs = append(f.reqs, rec{r.Method, r.URL.Path, r.URL.RawPath, r.URL.RawQuery, r.Header.Clone(), body})
	f.mu.Unlock()
	j := func(v any) { w.Header().Set("Content-Type", "application/json"); _ = json.NewEncoder(w).Encode(v) }
	p := r.URL.Path
	switch {
	case p == "/agent/v1/network/tools/ping":
		j(map[string]any{"events": []any{map[string]any{"type": "reply", "seq": 1, "rtt_ms": 1.5}}, "summary": map[string]any{"type": "summary", "host": "192.0.2.1", "sent": 1, "received": 1}})
	case p == "/agent/v1/network/tools/traceroute":
		j(map[string]any{"events": []any{map[string]any{"type": "hop", "ttl": 1, "addr": "192.0.2.254"}}, "summary": map[string]any{"hops": 1, "reached": true}})
	case p == "/agent/v1/network/tools/dns":
		j(map[string]any{"events": []any{}, "summary": map[string]any{"name": "example.com", "rcode": "NOERROR", "records": []any{map[string]any{"rr_type": "A", "data": "192.0.2.7"}}}})
	case p == "/agent/v1/network/tools/tcp-test":
		j(map[string]any{"type": "summary", "host": "192.0.2.1", "port": 22, "open": true, "result": "open"})
	case p == "/agent/v1/network/tools/neighbors":
		j(map[string]any{"items": []any{map[string]any{"link": "eth0", "ip": "192.0.2.1", "state": "reachable"}}})
	case p == "/agent/v1/network/interfaces":
		j(map[string]any{"items": []any{map[string]any{"name": "eth0", "addrs": []string{"192.0.2.10/24"}, "management": true}}})
	case p == "/agent/v1/pcap/captures" && r.Method == "GET":
		j(map[string]any{"items": []any{map[string]any{"state": "running", "spec": map[string]any{"id": "c1", "interface": "eth1"}}}})
	case p == "/agent/v1/pcap/rings" && r.Method == "GET":
		j(map[string]any{"items": []any{map[string]any{"state": "armed", "spec": map[string]any{"id": "r1", "interface": "eth1"}}}})
	case p == "/agent/v1/pcap/files":
		j(map[string]any{"items": []any{map[string]any{"name": "c1.pcap", "size": 24}}})
	case strings.HasSuffix(p, "/file") || strings.HasPrefix(p, "/agent/v1/pcap/files/"):
		if strings.Contains(p, "missing") {
			w.WriteHeader(404)
			j(map[string]any{"error": contracts.Errf(contracts.ErrNotFound, "no such file")})
			return
		}
		w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
		_, _ = w.Write([]byte("PCAPDATA"))
	case strings.HasPrefix(p, "/agent/v1/pcap/captures"):
		j(map[string]any{"state": "running", "spec": map[string]any{"id": "c1"}, "file": "c1.pcap"})
	case strings.HasPrefix(p, "/agent/v1/pcap/rings"):
		j(map[string]any{"state": "triggered", "spec": map[string]any{"id": "r1"}})
	default:
		w.WriteHeader(404)
	}
}

func newFake(t *testing.T) (*fakeAgent, *Client) {
	t.Helper()
	f := &fakeAgent{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := New(srv.URL, nil, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	return f, c
}

func TestTypedHelpers(t *testing.T) {
	f, c := newFake(t)
	p := contracts.Principal{Name: "anonymous", Source: contracts.SourceREST, Remote: "192.0.2.50:1234"}
	ctx := WithCall(context.Background(), CallContext{Principal: &p, MgmtPeers: []string{"192.0.2.50", "198.51.100.9"}, MgmtListener: "192.0.2.10:8443", RequestID: "req-1"})

	pr, err := c.Ping(ctx, PingRequest{Host: "192.0.2.1", Iface: "eth1", Count: 1, Timeout: contracts.Duration(time.Second)})
	if err != nil || pr.Summary.Received != 1 || len(pr.Events) != 1 {
		t.Fatalf("ping %+v %v", pr, err)
	}
	l := f.last()
	if l.Body["iface"] != "eth1" || l.Body["timeout"] != "1s" {
		t.Fatalf("ping body %v", l.Body)
	}
	if l.Header.Get(HeaderMgmtPeers) != "192.0.2.50,198.51.100.9" || l.Header.Get(HeaderMgmtListener) != "192.0.2.10:8443" || l.Header.Get(HeaderRequestID) != "req-1" {
		t.Fatalf("headers %v", l.Header)
	}
	var gotP contracts.Principal
	if err := json.Unmarshal([]byte(l.Header.Get(HeaderPrincipal)), &gotP); err != nil || gotP.Remote != p.Remote {
		t.Fatalf("principal %q", l.Header.Get(HeaderPrincipal))
	}
	if tr, err := c.Traceroute(ctx, TracerouteRequest{Host: "192.0.2.1"}); err != nil || !tr.Summary.Reached || tr.Events[0].Addr != "192.0.2.254" {
		t.Fatalf("trace %+v %v", tr, err)
	}
	if d, err := c.DNSLookup(ctx, DNSRequest{Name: "example.com"}); err != nil || d.Summary.Records[0].Data != "192.0.2.7" {
		t.Fatalf("dns %+v %v", d, err)
	}
	if r, err := c.TCPTest(ctx, TCPTestRequest{Host: "192.0.2.1", Port: 22}); err != nil || !r.Open {
		t.Fatalf("tcp %+v %v", r, err)
	}
	if n, err := c.Neighbors(ctx, "eth1"); err != nil || len(n) != 1 || f.last().Query != "iface=eth1" {
		t.Fatalf("neigh %+v %v", n, err)
	}
	if f.last().Header.Get(HeaderPrincipal) != "" {
		t.Fatal("principal sent on GET")
	}
	if _, err := c.Neighbors(ctx, ""); err != nil || f.last().Query != "" {
		t.Fatalf("neigh all %v", err)
	}
	if ifs, err := c.Interfaces(ctx); err != nil || ifs[0].Addrs[0] != "192.0.2.10/24" || !ifs[0].Management {
		t.Fatalf("ifaces %+v %v", ifs, err)
	}
	if cp, err := c.StartCapture(ctx, CaptureSpec{Interface: "eth1", Duration: contracts.Duration(time.Minute)}); err != nil || cp.File != "c1.pcap" {
		t.Fatalf("start %+v %v", cp, err)
	}
	if l := f.last(); l.Method != "POST" || l.Body["duration"] != "1m0s" {
		t.Fatalf("start body %+v", l)
	}
	if cs, err := c.ListCaptures(ctx); err != nil || cs[0].Spec.ID != "c1" {
		t.Fatalf("list %+v %v", cs, err)
	}
	if _, err := c.GetCapture(ctx, "c1"); err != nil || f.last().Path != "/agent/v1/pcap/captures/c1" {
		t.Fatal(err)
	}
	if _, err := c.StopCapture(ctx, "c1"); err != nil || f.last().Path != "/agent/v1/pcap/captures/c1/stop" {
		t.Fatal(err)
	}
	if _, err := c.StartRing(ctx, RingSpec{ID: "r1", Interface: "eth1", PreWindow: contracts.Duration(time.Minute)}); err != nil || f.last().Body["pre_window"] != "1m0s" {
		t.Fatal(err)
	}
	if rs, err := c.ListRings(ctx); err != nil || rs[0].State != "armed" {
		t.Fatal(err)
	}
	if _, err := c.GetRing(ctx, "r1"); err != nil {
		t.Fatal(err)
	}
	if r, err := c.TriggerRing(ctx, "r1"); err != nil || r.State != "triggered" || f.last().Path != "/agent/v1/pcap/rings/r1/trigger" {
		t.Fatal(err)
	}
	if _, err := c.StopRing(ctx, "r1"); err != nil || f.last().Path != "/agent/v1/pcap/rings/r1/stop" {
		t.Fatal(err)
	}
	if fs, err := c.ListPcapFiles(ctx); err != nil || fs[0].Name != "c1.pcap" {
		t.Fatal(err)
	}
	for _, get := range []func() (io.ReadCloser, error){
		func() (io.ReadCloser, error) { return c.DownloadPcapFile(ctx, "c1.pcap") },
		func() (io.ReadCloser, error) { return c.DownloadCapture(ctx, "c1") },
	} {
		rc, err := get()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		if string(b) != "PCAPDATA" {
			t.Fatalf("download %q", b)
		}
	}
	if _, err := c.DownloadPcapFile(ctx, "missing.pcap"); err == nil || err.(*contracts.Error).Code != contracts.ErrNotFound {
		t.Fatalf("missing: %v", err)
	}
	// Escaped segment reaches the agent escaped, not double-escaped.
	_, _ = c.GetCapture(ctx, "a/b")
	if l := f.last(); l.Path != "/agent/v1/pcap/captures/a/b" || l.RawPath != "/agent/v1/pcap/captures/a%2Fb" {
		t.Fatalf("escape %+v", l)
	}
}

func TestDoAndProxyAllowed(t *testing.T) {
	cases := map[string]bool{
		"/agent/v1/network/interfaces":          true,
		"/agent/v1/services":                    true,
		"/agent/v1/services/nat/r1":             true,
		"/agent/v1/pcap/files/x.pcap":           true,
		"/agent/v1/services/":                   false,
		"/agent/v1/usb/topology":                false,
		"/agent/v1/pki/issue":                   false,
		"/agent/v1/network/../pki/issue":        false,
		"/agent/v1/network/%2e%2e/pki":          false,
		"/agent/v1/network/x?y=1":               false,
		"":                                      false,
		"/agent/v1/network/a%zz":                false,
		"/agent/v1/network/a%00":                false,
		"/agent/v1/networkx":                    false,
		"/agent/v1/pcap/captures/a%2Fb/stop":    true,
		"/agent/v1/network//interfaces":         false,
		"/agent/v1/network/interfaces/eth0/../": false,
	}
	for p, want := range cases {
		if got := ProxyAllowed(p); got != want {
			t.Errorf("ProxyAllowed(%q)=%v", p, got)
		}
	}
	f, c := newFake(t)
	if _, err := c.Do(context.Background(), "GET", "/agent/v1/pki/ca", nil, nil, nil); err == nil || err.(*contracts.Error).Code != contracts.ErrForbidden {
		t.Fatalf("disallowed: %v", err)
	}
	h := http.Header{"Accept": {"application/x-ndjson"}}
	resp, err := c.Do(context.Background(), "POST", "/agent/v1/network/tools/ping", url.Values{"stream": {"1"}}, h, strings.NewReader(`{"host":"192.0.2.1"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if l := f.last(); l.Query != "stream=1" || l.Header.Get("Accept") != "application/x-ndjson" || l.Body["host"] != "192.0.2.1" {
		t.Fatalf("%+v", l)
	}
	resp, err = c.Do(context.Background(), "GET", "/agent/v1/network/nope", nil, nil, nil)
	if err != nil || resp.StatusCode != 404 {
		t.Fatalf("raw 404: %v", err)
	}
	if ce := ResponseError(resp); ce.Code != contracts.ErrNotFound {
		t.Fatalf("%+v", ce)
	}
	resp.Body.Close()

	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	dead, _ := New(srv.URL, nil, nil)
	_, err = dead.Do(context.Background(), "GET", "/agent/v1/network/interfaces", nil, nil, nil)
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrUnavailable || ce.Details["component"] != "agent" {
		t.Fatalf("unreachable: %v", err)
	}
	if _, err := dead.Interfaces(context.Background()); !errors.As(err, &ce) || ce.Details["component"] != "agent" {
		t.Fatalf("typed unreachable: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := dead.Do(ctx, "GET", "/agent/v1/network/interfaces", nil, nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	if _, err := dead.Do(context.Background(), "BAD METHOD", "/agent/v1/network/interfaces", nil, nil, nil); err == nil {
		t.Fatal("bad method accepted")
	}
	if _, err := dead.DownloadCapture(ctx, "x"); err == nil {
		t.Fatal("download on dead agent")
	}
}

func TestErrorFromAndHeaders(t *testing.T) {
	for st, want := range map[int]contracts.ErrorCode{400: contracts.ErrInvalid, 405: contracts.ErrInvalid, 401: contracts.ErrForbidden,
		403: contracts.ErrForbidden, 404: contracts.ErrNotFound, 409: contracts.ErrConflict, 429: contracts.ErrResourceLimit, 504: contracts.ErrUnavailable, 500: contracts.ErrInternal} {
		if e := errorFrom(st, "x", nil); e.Code != want || e.Message != "agent: x" {
			t.Errorf("%d %+v", st, e)
		}
	}
	if e := errorFrom(409, "", []byte(`{"error":{"code":"conflict","message":"pending","details":{"transaction_id":"t1"}}}`)); e.Details["transaction_id"] != "t1" {
		t.Fatalf("%+v", e)
	}
	if e := errorFrom(500, "", []byte(strings.Repeat("x", 1000))); len(e.Message) > 520 {
		t.Fatal("unbounded message")
	}
	h := http.Header{}
	applyCallHeaders(context.Background(), h, "POST")
	if len(h) != 0 {
		t.Fatal("headers without call context")
	}
	peers := make([]string, 100)
	for i := range peers {
		peers[i] = "192.0.2.1"
	}
	ctx := WithCall(context.Background(), CallContext{MgmtPeers: peers, MgmtListener: "bad\r\nx", RequestID: "a\nb"})
	applyCallHeaders(ctx, h, "POST")
	if n := strings.Count(h.Get(HeaderMgmtPeers), ","); n != MaxMgmtPeers-1 || h.Get(HeaderMgmtListener) != "" || h.Get(HeaderRequestID) != "" {
		t.Fatalf("%v", h)
	}
	if _, ok := CallFrom(context.Background()); ok {
		t.Fatal("CallFrom on empty ctx")
	}
}

func TestDoBadEscapedPathInTypedCall(t *testing.T) {
	_, c := newFake(t)
	if err := c.do(context.Background(), c.hc, "GET", "/agent/v1/pcap/captures/%zz", nil, nil, nil); err == nil {
		t.Fatal("bad escape accepted")
	}
}
