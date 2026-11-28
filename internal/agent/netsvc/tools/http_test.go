package tools

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func httpKit(t *testing.T) (*http.ServeMux, string) {
	conn := newFakeICMP(false)
	kit := pingKit(conn, nil)
	nl := systest.NewNetlink()
	nl.SetNeighbors(sys.Neighbor{Link: "eth0", IP: netip.MustParseAddr("192.0.2.2"), State: "reachable"})
	kit.Netlink = nl
	r := systest.NewRunner()
	r.StartHook = func(c sys.Cmd, p *systest.Process) error {
		go func() { p.WriteStdout(traceOut); p.Exit(nil) }()
		return nil
	}
	kit.Runner = r
	mux := http.NewServeMux()
	kit.Register(mux, httpx.AllowAll)
	return mux, startDNS(t)
}

func do(mux *http.ServeMux, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func TestHTTPAggregated(t *testing.T) {
	mux, dnsSrv := httpKit(t)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	tests := []struct {
		path, body string
		status     int
		check      func(t *testing.T, b []byte)
	}{
		{"/agent/v1/network/tools/ping", `{"host":"192.0.2.1","count":2,"interval":"1ms"}`, 200, func(t *testing.T, b []byte) {
			var a struct {
				Events  []PingEvent
				Summary PingSummary
			}
			json.Unmarshal(b, &a)
			if len(a.Events) != 2 || a.Summary.Received != 2 {
				t.Fatalf("%s", b)
			}
		}},
		{"/agent/v1/network/tools/traceroute", `{"host":"192.0.2.9"}`, 200, func(t *testing.T, b []byte) {
			var a struct {
				Events  []Hop
				Summary TracerouteSummary
			}
			json.Unmarshal(b, &a)
			if len(a.Events) != 3 || !a.Summary.Reached {
				t.Fatalf("%s", b)
			}
		}},
		{"/agent/v1/network/tools/dns", `{"name":"fortimanager.lab","server":"` + dnsSrv + `"}`, 200, func(t *testing.T, b []byte) {
			if !strings.Contains(string(b), "192.0.2.10") {
				t.Fatalf("%s", b)
			}
		}},
		{"/agent/v1/network/tools/tcp-test", `{"host":"127.0.0.1","port":` + port + `}`, 200, func(t *testing.T, b []byte) {
			var r TCPTestResult
			json.Unmarshal(b, &r)
			if !r.Open {
				t.Fatalf("%s", b)
			}
		}},
		{"/agent/v1/network/tools/ping", `{"host":"-x"}`, 400, nil},
		{"/agent/v1/network/tools/ping", `{"bogus":1}`, 400, nil},
		{"/agent/v1/network/tools/traceroute", `not json`, 400, nil},
		{"/agent/v1/network/tools/dns", `{"name":1}`, 400, nil},
		{"/agent/v1/network/tools/tcp-test", `{"port":"x"}`, 400, nil},
		{"/agent/v1/network/tools/tcp-test", `{"host":"192.0.2.1","port":0}`, 400, nil},
	}
	for _, tc := range tests {
		t.Run(tc.path+tc.body, func(t *testing.T) {
			rec := do(mux, "POST", tc.path, tc.body, nil)
			if rec.Code != tc.status {
				t.Fatalf("status %d: %s", rec.Code, rec.Body)
			}
			if tc.check != nil {
				tc.check(t, rec.Body.Bytes())
			}
		})
	}
}

func TestHTTPStreamAndNeighbors(t *testing.T) {
	mux, _ := httpKit(t)
	rec := do(mux, "POST", "/agent/v1/network/tools/ping?stream=1", `{"host":"192.0.2.1","count":3,"interval":"1ms"}`, nil)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("%d %s", rec.Code, rec.Header())
	}
	sc := bufio.NewScanner(rec.Body)
	var lines []map[string]any
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, m)
	}
	if len(lines) != 4 || lines[3]["type"] != "summary" {
		t.Fatalf("lines = %v", lines)
	}

	// Stream with an immediate error yields an error envelope.
	rec = do(mux, "POST", "/agent/v1/network/tools/ping", `{"host":"nx.example"}`, map[string]string{"Accept": "application/x-ndjson"})
	if rec.Code != 404 || !strings.Contains(rec.Body.String(), `"not_found"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}

	rec = do(mux, "GET", "/agent/v1/network/tools/neighbors?iface=eth0", "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "192.0.2.2") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	rec = do(mux, "GET", "/agent/v1/network/tools/neighbors?iface=nomatch", "", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	rec = do(mux, "GET", "/agent/v1/network/tools/neighbors?iface=a/b", "", nil)
	if rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func TestHTTPForbidden(t *testing.T) {
	kit := &Toolkit{}
	mux := http.NewServeMux()
	var seen []string
	kit.Register(mux, httpx.AuthorizerFunc(func(r *http.Request, action string) error {
		seen = append(seen, action)
		return contracts.Errf(contracts.ErrForbidden, "broker may not")
	}))
	for _, p := range []string{"ping", "traceroute", "dns", "tcp-test"} {
		if rec := do(mux, "POST", "/agent/v1/network/tools/"+p, `{}`, nil); rec.Code != 403 {
			t.Fatalf("%s: %d", p, rec.Code)
		}
	}
	if rec := do(mux, "GET", "/agent/v1/network/tools/neighbors", "", nil); rec.Code != 403 {
		t.Fatal(rec.Code)
	}
	if strings.Join(seen, ",") != "network.tools,network.tools,network.tools,network.tools,network.read" {
		t.Fatal(seen)
	}
}

func TestRunToolBufferCapAndStreamFail(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/", nil)
	runTool(rec, req, func(_ context.Context, e Emit) (any, error) {
		for i := 0; i < maxBufferedEvents+5; i++ {
			_ = e(i)
		}
		return "done", nil
	})
	var a Aggregated
	json.Unmarshal(rec.Body.Bytes(), &a)
	if len(a.Events) != maxBufferedEvents || !a.Truncated || a.Summary != "done" {
		t.Fatalf("len=%d trunc=%v", len(a.Events), a.Truncated)
	}
	// Streaming failure after some output: final error line.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/?stream=1", nil)
	runTool(rec, req, func(_ context.Context, e Emit) (any, error) {
		_ = e(map[string]int{"n": 1})
		return nil, errors.New("mid-stream")
	})
	out := rec.Body.String()
	if !strings.Contains(out, `"n":1`) || !strings.Contains(out, "mid-stream") || strings.Count(out, "\n") != 2 {
		t.Fatalf("%q", out)
	}

}
