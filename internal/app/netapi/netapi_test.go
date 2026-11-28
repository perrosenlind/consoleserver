package netapi

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// TestAllRoutes drives every route of the table and checks the agent saw
// the mapped method and path, with identifiers substituted.
func TestAllRoutes(t *testing.T) {
	e := newEnv(t, nil)
	if len(e.h.routes) < 70 {
		t.Fatalf("route table too small: %d", len(e.h.routes))
	}
	for _, rt := range e.h.routes {
		pub := strings.NewReplacer("{name}", "eth1.30", "{id}", "x_1").Replace("/api/v1" + rt.public)
		body := ""
		if rt.body {
			body = `{"a":1}`
			if rt.tool {
				body = `{"interface":"eth1","target":"192.0.2.1"}`
			}
		}
		w := e.do(rt.method, pub, body)
		if w.Code != 200 {
			t.Errorf("%s %s: %d %s", rt.method, pub, w.Code, w.Body.String())
			continue
		}
		want := strings.NewReplacer("{name}", "eth1.30", "{id}", "x_1").Replace("/agent/v1" + rt.agent)
		got := e.agent.last(t)
		if got.Method != rt.method || got.Path != want {
			t.Errorf("%s %s → %s %s, want %s", rt.method, pub, got.Method, got.Path, want)
		}
		if rt.body && len(got.Body) == 0 {
			t.Errorf("%s %s: body not forwarded", rt.method, pub)
		}
		if !rt.body && len(got.Body) != 0 {
			t.Errorf("%s %s: unexpected body", rt.method, pub)
		}
	}
	m := e.h.Routes()
	for k, v := range map[string]string{
		"POST /api/v1/network/changes/{id}/confirm":    "/agent/v1/network/transactions/{id}/confirm",
		"GET /api/v1/pcap/captures/{id}/download":      "/agent/v1/pcap/captures/{id}/file",
		"POST /api/v1/captures/{id}/trigger":           "/agent/v1/pcap/rings/{id}/trigger",
		"GET /api/v1/services":                         "/agent/v1/services",
		"POST /api/v1/services/service-ap/{id}/secret": "/agent/v1/services/service-ap/{id}/secret",
	} {
		if m[k] != v {
			t.Errorf("Routes[%q] = %q", k, m[k])
		}
	}
}

func TestHeadersAndQuery(t *testing.T) {
	e := newEnv(t, func(d *Deps) {
		d.MgmtPeers = func() []string { return []string{"198.51.100.7", "192.0.2.50", "not-an-ip", "[2001:db8::1]:443"} }
	})
	w := e.do("DELETE", "/api/v1/network/interfaces/eth1/dhcp?revert_after=30s&evil=1", "", "X-Request-Id", "req-42", "Cookie", "secret=1")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	got := e.agent.last(t)
	if got.Query["revert_after"][0] != "30s" || got.Query["evil"] != nil {
		t.Fatalf("query %v", got.Query)
	}
	if v := got.Header.Get(agentclient.HeaderMgmtPeers); v != "192.0.2.50,198.51.100.7,2001:db8::1" {
		t.Fatalf("peers %q", v)
	}
	if got.Header.Get("Cookie") != "" || got.Header.Get(agentclient.HeaderRequestID) != "req-42" {
		t.Fatalf("headers %v", got.Header)
	}
	var p contracts.Principal
	if err := json.Unmarshal([]byte(got.Header.Get(agentclient.HeaderPrincipal)), &p); err != nil || p.ClientID != "c-1" {
		t.Fatalf("principal %q", got.Header.Get(agentclient.HeaderPrincipal))
	}
	// neighbors: public ?interface= becomes agent ?iface=.
	e.do("GET", "/api/v1/network/tools/neighbors?interface=eth2", "")
	if q := e.agent.last(t).Query; q["iface"][0] != "eth2" {
		t.Fatalf("neighbors query %v", q)
	}
	// Peers from the request when the principal has no remote.
	if ps := e.h.peers(""); len(ps) != 3 {
		t.Fatalf("peers without remote: %v", ps)
	}
}

func TestPendingTransactionSurfaced(t *testing.T) {
	e := newEnv(t, nil)
	change := map[string]any{"applied": true, "pending": true, "transaction": map[string]any{"id": "tx1", "state": "pending",
		"deadline": "2026-11-28T10:01:00Z", "link": "eth0"}}
	e.agent.on("PUT /agent/v1/network/interfaces/eth0/static", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, change) })
	w := e.do("PUT", "/api/v1/network/interfaces/eth0/static", `{"addrs":["192.0.2.10/24"],"revert_after":"60s"}`)
	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got["pending"] != true || got["transaction"].(map[string]any)["id"] != "tx1" {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if n := e.agent.count(); n != 1 {
		t.Fatalf("proxy made %d agent calls (must not auto-confirm)", n)
	}
	if e.agent.last(t).Header.Get(agentclient.HeaderMgmtPeers) != "192.0.2.50" {
		t.Fatal("management peer not forwarded")
	}
	w = e.do("POST", "/api/v1/network/transactions/tx1/confirm", "")
	if w.Code != 200 || e.agent.last(t).Path != "/agent/v1/network/transactions/tx1/confirm" {
		t.Fatal(w.Code)
	}
}

func TestErrorMapping(t *testing.T) {
	e := newEnv(t, nil)
	e.agent.on("POST /agent/v1/network/transactions/t9/confirm", agentErr(409, contracts.ErrConflict, "already reverted", map[string]any{"transaction_id": "t9"}))
	e.agent.on("POST /agent/v1/pcap/captures", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "5")
		agentErr(429, contracts.ErrResourceLimit, "concurrent captures 2/2", map[string]any{"limit": 2})(w, r)
	})
	e.agent.on("GET /agent/v1/services/nat/ruleset", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("boom"))
	})
	e.agent.on("GET /agent/v1/services/ntp", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) })
	w := e.do("POST", "/api/v1/network/transactions/t9/confirm", "")
	if ce := decodeErr(t, w); w.Code != 409 || ce.Code != contracts.ErrConflict || ce.Details["transaction_id"] != "t9" {
		t.Fatalf("%d %+v", w.Code, ce)
	}
	w = e.do("POST", "/api/v1/captures", `{"interface":"eth1"}`)
	if ce := decodeErr(t, w); w.Code != 429 || ce.Code != contracts.ErrResourceLimit || w.Header().Get("Retry-After") != "5" {
		t.Fatalf("%d %+v", w.Code, ce)
	}
	w = e.do("GET", "/api/v1/services/nat/ruleset", "")
	if ce := decodeErr(t, w); w.Code != 500 || ce.Code != contracts.ErrInternal {
		t.Fatalf("%d %+v", w.Code, ce)
	}
	w = e.do("GET", "/api/v1/services/ntp", "")
	if ce := decodeErr(t, w); w.Code != 404 || ce.Code != contracts.ErrNotFound {
		t.Fatalf("%d %+v", w.Code, ce)
	}
	// Agent unreachable → 503 with component agent.
	e.srv.Close()
	w = e.do("GET", "/api/v1/network/interfaces", "")
	if ce := decodeErr(t, w); w.Code != 503 || ce.Details["component"] != "agent" {
		t.Fatalf("%d %+v", w.Code, ce)
	}
	// No agent configured.
	e2 := newEnv(t, func(d *Deps) { d.Agent = nil })
	w = e2.do("GET", "/api/v1/pcap/files", "")
	if ce := decodeErr(t, w); w.Code != 503 || ce.Details["component"] != "agent" {
		t.Fatalf("%d %+v", w.Code, ce)
	}
}

func TestAuthzAndValidation(t *testing.T) {
	var seen []string
	e := newEnv(t, func(d *Deps) {
		d.Authz = authz.Func(func(p contracts.Principal, action, res string) error {
			seen = append(seen, action+":"+res)
			if action == ActNetworkWrite {
				return contracts.Errf(contracts.ErrForbidden, "denied")
			}
			return nil
		})
	})
	w := e.do("PUT", "/api/v1/network/interfaces/eth0/link", `{"up":false}`)
	if w.Code != 403 || e.agent.count() != 0 {
		t.Fatalf("%d", w.Code)
	}
	e.do("GET", "/api/v1/pcap/captures/c1", "")
	if seen[len(seen)-1] != "pcap.read:c1" {
		t.Fatalf("%v", seen)
	}
	// Identifiers that could escape the agent path are refused.
	for _, p := range []string{"/api/v1/pcap/captures/..%2Fpki", "/api/v1/pcap/captures/a%2Fb", "/api/v1/pcap/files/-x"} {
		w := e.do("GET", p, "")
		if w.Code != 400 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if e.agent.count() != 1 {
		t.Fatalf("agent reached %d times", e.agent.count())
	}
	// Simple (CSRF-able) content types are refused before the agent.
	before := e.agent.count()
	if w := e.do("POST", "/api/v1/services/nat", `{"id":"n1"}`, "Content-Type", "text/plain"); w.Code != 400 || e.agent.count() != before {
		t.Fatalf("text/plain body: %d", w.Code)
	}
	// Body bound.
	big := `{"a":"` + strings.Repeat("x", MaxBody) + `"}`
	if w := e.do("POST", "/api/v1/pcap/rings", big); w.Code != 413 {
		t.Fatalf("big body %d", w.Code)
	}
}

func TestToolBodyTranslation(t *testing.T) {
	e := newEnv(t, nil)
	w := e.do("POST", "/api/v1/network/tools/ping", `{"target":"192.0.2.1","interface":"eth1","count":2}`)
	b := e.agent.last(t).jsonBody(t)
	if w.Code != 200 || b["host"] != "192.0.2.1" || b["iface"] != "eth1" || b["target"] != nil || b["count"] != 2.0 {
		t.Fatalf("%d %v", w.Code, b)
	}
	e.do("POST", "/api/v1/network/tools/dns", `{"name":"example.com","interface":"auto"}`)
	if b := e.agent.last(t).jsonBody(t); b["iface"] != nil || b["name"] != "example.com" {
		t.Fatalf("auto: %v", b)
	}
	e.do("POST", "/api/v1/network/tools/tcp-test", `{"host":"192.0.2.1","port":22,"iface":"eth1"}`)
	if b := e.agent.last(t).jsonBody(t); b["iface"] != "eth1" {
		t.Fatalf("agent names: %v", b)
	}
	n := e.agent.count()
	for _, body := range []string{``, `[1]`, `{"target":"192.0.2.1"}`, `{"target":"x","host":"y","interface":"eth1"}`,
		`{"host":"x","interface":"eth1","iface":"eth2"}`, `{"host":"x","interface":""}`, `{"host":"x","interface":3}`} {
		w := e.do("POST", "/api/v1/network/tools/traceroute", body)
		if w.Code != 400 {
			t.Errorf("%q: %d", body, w.Code)
		}
	}
	if e.agent.count() != n {
		t.Fatal("invalid tool bodies reached the agent")
	}
}

// TestStreaming checks NDJSON events are flushed through one at a time:
// the fake agent sends the second event only after the client read the
// first, which deadlocks if the proxy buffers.
func TestStreaming(t *testing.T) {
	e := newEnv(t, nil)
	gotFirst := make(chan struct{})
	e.agent.on("POST /agent/v1/network/tools/ping", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("stream") != "1" || r.Header.Get("Accept") != "application/x-ndjson" {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/x-ndjson")
		_, _ = w.Write([]byte(`{"type":"reply","seq":1}` + "\n"))
		w.(http.Flusher).Flush()
		select {
		case <-gotFirst:
		case <-time.After(5 * time.Second):
			return
		}
		_, _ = w.Write([]byte(`{"type":"summary","sent":1}` + "\n"))
	})
	front := httptest.NewServer(authz.Middleware(e.mux))
	defer front.Close()
	req, _ := http.NewRequest("POST", front.URL+"/api/v1/network/tools/ping?stream=1", strings.NewReader(`{"target":"192.0.2.1","interface":"eth1"}`))
	req.Header.Set("Accept", "application/x-ndjson")
	req.Header.Set("Content-Type", "application/json")
	resp, err := front.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("ct %q", resp.Header.Get("Content-Type"))
	}
	br := bufio.NewReader(resp.Body)
	l1, err := br.ReadString('\n')
	if err != nil || !strings.Contains(l1, `"reply"`) {
		t.Fatalf("first line %q %v", l1, err)
	}
	close(gotFirst)
	l2, _ := br.ReadString('\n')
	if !strings.Contains(l2, "summary") {
		t.Fatalf("second line %q", l2)
	}
	// The real client address reached the agent as management peer.
	if v := e.agent.last(t).Header.Get(agentclient.HeaderMgmtPeers); v != "127.0.0.1" {
		t.Fatalf("peers %q", v)
	}
	if e.agent.last(t).Header.Get(agentclient.HeaderMgmtListener) == "" {
		t.Fatal("listener not forwarded")
	}
}

func TestDownload(t *testing.T) {
	e := newEnv(t, nil)
	payload := strings.Repeat("P", 200<<10)
	e.agent.on("GET /agent/v1/pcap/captures/c1/file", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "bytes=0-" {
			w.WriteHeader(400)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
		w.Header().Set("Content-Disposition", `attachment; filename="c1.pcap"`)
		w.Header().Set("X-Internal", "leak")
		_, _ = io.WriteString(w, payload)
	})
	e.agent.on("DELETE /agent/v1/pcap/files/a.pcap", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	w := e.do("GET", "/api/v1/pcap/captures/c1/download", "", "Range", "bytes=0-")
	if w.Code != 200 || w.Body.String() != payload || w.Header().Get("Content-Disposition") == "" || w.Header().Get("X-Internal") != "" {
		t.Fatalf("%d %d %v", w.Code, w.Body.Len(), w.Header())
	}
	if w := e.do("DELETE", "/api/v1/pcap/files/a.pcap", ""); w.Code != 204 || w.Body.Len() != 0 {
		t.Fatalf("delete %d", w.Code)
	}
}

type failWriter struct{ *httptest.ResponseRecorder }

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("client gone") }

func TestRelayClientGone(t *testing.T) {
	resp := &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("data"))}
	relay(failWriter{httptest.NewRecorder()}, resp)
}
