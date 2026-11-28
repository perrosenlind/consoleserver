package netapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// fakeVault implements SecretWriter and SecretResolver.
type fakeVault struct {
	mu       sync.Mutex
	vals     map[string][]byte
	kinds    map[string]string
	names    []string
	puts     int
	putErr   error
	resolved [][]byte // slices handed out by Bytes (checked for zeroing)
}

func newVault() *fakeVault {
	return &fakeVault{vals: map[string][]byte{}, kinds: map[string]string{}}
}

func (v *fakeVault) PutSecret(_ context.Context, name, kind string, value []byte) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.puts++
	if v.putErr != nil {
		return "", v.putErr
	}
	id := fmt.Sprintf("sec_%d", v.puts)
	v.vals[id] = append([]byte(nil), value...)
	v.kinds[id] = kind
	v.names = append(v.names, name)
	return id, nil
}

func (v *fakeVault) Bytes(_ context.Context, ref string) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	b, ok := v.vals[ref]
	if !ok {
		return nil, contracts.Errf(contracts.ErrNotFound, "secret not found")
	}
	out := append([]byte(nil), b...)
	v.resolved = append(v.resolved, out)
	return out, nil
}

// Plaintexts used by the tests; the first needs JSON escaping.
const (
	plainA = `s3cr3t"pa\ss-A`
	plainB = "lab-passphrase-B"
)

func jq(s string) string { b, _ := json.Marshal(s); return string(b) }

type wifiEnv struct {
	*env
	vault *fakeVault
	logs  *bytes.Buffer
	logMu *sync.Mutex
}

type lockedBuf struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (l lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func newWifiEnv(t *testing.T, mod func(*Deps)) *wifiEnv {
	t.Helper()
	v := newVault()
	buf, mu := &bytes.Buffer{}, &sync.Mutex{}
	e := newEnv(t, func(d *Deps) {
		d.Secrets, d.SecretResolver = v, v
		d.Logger = slog.New(slog.NewJSONHandler(lockedBuf{mu, buf}, &slog.HandlerOptions{Level: slog.LevelDebug}))
		if mod != nil {
			mod(d)
		}
	})
	return &wifiEnv{env: e, vault: v, logs: buf, logMu: mu}
}

// noLeak fails if any plaintext appears in the response or the logs.
func (e *wifiEnv) noLeak(t *testing.T, body string) {
	t.Helper()
	e.logMu.Lock()
	logs := e.logs.String()
	e.logMu.Unlock()
	for _, p := range []string{plainA, plainB, strings.Trim(jq(plainA), `"`), "s3cr3t"} {
		if strings.Contains(body, p) {
			t.Fatalf("plaintext %q in response: %s", p, body)
		}
		if strings.Contains(logs, p) {
			t.Fatalf("plaintext %q in logs: %s", p, logs)
		}
	}
	for _, k := range []string{`"passphrase":`, `"psk":`} {
		if strings.Contains(body, k) {
			t.Fatalf("%s key in response: %s", k, body)
		}
	}
}

// lastBody returns the body of the request being served (fakeAgent has
// already consumed r.Body).
func (f *fakeAgent) lastBody() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reqs[len(f.reqs)-1].Body
}

// echo answers with the request body (as a hostile agent echoing secrets).
func (e *wifiEnv) echo(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(e.agent.lastBody())
}

func TestWifiRoutesMapped(t *testing.T) {
	e := newWifiEnv(t, nil)
	m := e.h.Routes()
	for _, k := range []string{
		"GET /api/v1/network/wifi/interfaces", "GET /api/v1/network/wifi/scan", "POST /api/v1/network/wifi/scan",
		"GET /api/v1/network/wifi/status", "GET /api/v1/network/wifi/profiles", "POST /api/v1/network/wifi/profiles",
		"GET /api/v1/network/wifi/profiles/{id}", "PUT /api/v1/network/wifi/profiles/{id}", "PATCH /api/v1/network/wifi/profiles/{id}",
		"DELETE /api/v1/network/wifi/profiles/{id}", "POST /api/v1/network/wifi/profiles/{id}/connect",
		"POST /api/v1/network/wifi/profiles/{id}/disconnect", "PUT /api/v1/network/wifi/profiles/order",
		"POST /api/v1/network/wifi/profiles/bulk", "GET /api/v1/network/wifi/roaming", "PUT /api/v1/network/wifi/roaming",
	} {
		want := "/agent/v1" + strings.TrimPrefix(strings.SplitN(k, " ", 2)[1], "/api/v1")
		if m[k] != want {
			t.Errorf("Routes[%q] = %q, want %q", k, m[k], want)
		}
	}
	// Order is not swallowed by /profiles/{id}; mgmt headers and revert query pass.
	w := e.do("PUT", "/api/v1/network/wifi/profiles/order?revert_after=60s", `{"order":["a","b"]}`)
	got := e.agent.last(t)
	if w.Code != 200 || got.Path != "/agent/v1/network/wifi/profiles/order" || got.Query["revert_after"][0] != "60s" {
		t.Fatalf("%d %s %v", w.Code, got.Path, got.Query)
	}
	if got.Header.Get(agentclient.HeaderMgmtPeers) != "192.0.2.50" || got.Header.Get(agentclient.HeaderPrincipal) == "" {
		t.Fatalf("headers %v", got.Header)
	}
	// Pending transactions pass through unchanged.
	tx := map[string]any{"transaction": map[string]any{"id": "tx1", "state": "pending", "revert_at": "2026-11-28T10:01:00Z"}}
	e.agent.on("POST /agent/v1/network/wifi/profiles/p1/connect", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 202, tx) })
	w = e.do("POST", "/api/v1/network/wifi/profiles/p1/connect", `{"confirm_management":true}`)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 202 || out["transaction"].(map[string]any)["id"] != "tx1" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	// Scan by GET forwards the interface query as iface.
	e.do("GET", "/api/v1/network/wifi/scan?interface=wlan0", "")
	if got := e.agent.last(t); got.Method != "GET" || got.Query["iface"][0] != "wlan0" {
		t.Fatalf("scan %+v", got)
	}
}

func TestWifiProfilePlaintext(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.agent.on("POST /agent/v1/network/wifi/profiles", e.echo)
	body := `{"id":"home","ssid":"lab-ssid","security":"wpa2","passphrase":` + jq(plainA) + `,"has_passphrase":false}`
	w := e.do("POST", "/api/v1/network/wifi/profiles", body)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())
	got := e.agent.last(t).jsonBody(t)
	if got["passphrase"] != plainA || got["passphrase_ref"] != "sec_1" || got["has_passphrase"] != nil || got["ssid"] != "lab-ssid" {
		t.Fatalf("agent body %v", got)
	}
	if string(e.vault.vals["sec_1"]) != plainA || e.vault.kinds["sec_1"] != "wifi_psk" || !strings.HasPrefix(e.vault.names[0], "wifi:wifi-client:home:") {
		t.Fatalf("vault %v %v %v", e.vault.vals, e.vault.kinds, e.vault.names)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["passphrase_ref"] != "sec_1" || out["has_passphrase"] != true || out["id"] != "home" {
		t.Fatalf("response %v", out)
	}
}

func TestWifiProfileRefOnly(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.vault.vals["sec_9"] = []byte(plainB)
	// The agent returns a nested psk (scrubbed) and its own has_passphrase.
	e.agent.on("PATCH /agent/v1/network/wifi/profiles/home", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"id": "home", "spec": map[string]any{"psk": plainB, "ssid": "lab-ssid"}, "items": []any{map[string]any{"password": ""}}})
	})
	w := e.do("PATCH", "/api/v1/network/wifi/profiles/home", `{"passphrase_ref":"sec_9"}`)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())
	if e.vault.puts != 0 {
		t.Fatal("ref path must not store a secret")
	}
	if got := e.agent.last(t).jsonBody(t); got["passphrase"] != plainB || got["passphrase_ref"] != "sec_9" {
		t.Fatalf("agent body %v", got)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["passphrase_ref"] != "sec_9" || out["spec"].(map[string]any)["has_passphrase"] != true {
		t.Fatalf("response %v", out)
	}
	if item := out["items"].([]any)[0].(map[string]any); item["has_passphrase"] != nil {
		t.Fatalf("empty password must not set has_passphrase: %v", item)
	}
	for _, b := range e.vault.resolved {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("resolved plaintext not zeroed: %q", b)
		}
	}
}

func TestWifiNoPassphrasePassThrough(t *testing.T) {
	e := newWifiEnv(t, func(d *Deps) { d.Secrets, d.SecretResolver = nil, nil })
	body := `{"ssid":"lab-ssid", "priority":3}`
	w := e.do("PUT", "/api/v1/network/wifi/profiles/home", body)
	if w.Code != 200 || string(e.agent.last(t).Body) != body {
		t.Fatalf("%d agent got %q", w.Code, e.agent.last(t).Body)
	}
	// null / empty passphrase is not a secret either.
	w = e.do("PUT", "/api/v1/network/wifi/profiles/home", `{"passphrase":null,"passphrase_ref":""}`)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestWifiVaultMissing(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(*Deps)
		body string
	}{
		{"no writer", func(d *Deps) { d.Secrets = nil }, `{"passphrase":` + jq(plainA) + `}`},
		{"no resolver", func(d *Deps) { d.SecretResolver = nil }, `{"passphrase_ref":"sec_1"}`},
		{"neither", func(d *Deps) { d.Secrets, d.SecretResolver = nil, nil }, `{"passphrase":` + jq(plainA) + `}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newWifiEnv(t, tc.mod)
			w := e.do("POST", "/api/v1/network/wifi/profiles", tc.body)
			if w.Code != 503 || decodeErr(t, w).Details["component"] != "vault" {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
			if e.agent.count() != 0 {
				t.Fatal("agent must not be called")
			}
			e.noLeak(t, w.Body.String())
		})
	}
}

func TestWifiInvalidSecrets(t *testing.T) {
	e := newWifiEnv(t, nil)
	for _, tc := range []struct {
		body  string
		code  int
		field string
	}{
		{`{"passphrase":"x1234567","passphrase_ref":"sec_1"}`, 400, "passphrase"},
		{`{"passphrase":12345678}`, 400, "passphrase"},
		{`{"passphrase_ref":5}`, 400, "passphrase_ref"},
		{`{"passphrase_ref":"sec_missing"}`, 400, "passphrase_ref"},
		{`[1,2]`, 400, ""},
		{`{"ap":{"passphrase":1}}`, 400, "passphrase"},
		{`{"ap":{"x":}}`, 400, ""},
	} {
		w := e.do("PUT", "/api/v1/network/wifi/roaming", tc.body)
		if w.Code != tc.code {
			t.Errorf("%s: %d %s", tc.body, w.Code, w.Body.String())
			continue
		}
		if ce := decodeErr(t, w); tc.field != "" && ce.Details["field"] != tc.field {
			t.Errorf("%s: details %v", tc.body, ce.Details)
		}
	}
	if e.agent.count() != 0 {
		t.Fatal("agent must not be called")
	}
}

func TestWifiVaultErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
	}{
		{contracts.Errf(contracts.ErrInvalid, "psk must be 8..63 characters"), 400},
		{contracts.Errf(contracts.ErrResourceLimit, "vault is full"), 429},
		{errors.New("disk on fire"), 503},
		{contracts.Errf(contracts.ErrInternal, "boom"), 503},
		{context.Canceled, 0},
	} {
		e := newWifiEnv(t, nil)
		e.vault.putErr = tc.err
		w := e.do("POST", "/api/v1/network/wifi/profiles", `{"passphrase":`+jq(plainA)+`}`)
		if tc.code != 0 && w.Code != tc.code {
			t.Errorf("%v: %d %s", tc.err, w.Code, w.Body.String())
		}
		if tc.code == 0 && w.Code < 400 {
			t.Errorf("%v: %d", tc.err, w.Code)
		}
		e.noLeak(t, w.Body.String())
	}
}

func TestWifiBulk(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.vault.vals["sec_ref"] = []byte(plainB)
	e.agent.on("POST /agent/v1/network/wifi/profiles/bulk", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Items []map[string]any `json:"items"`
		}
		_ = json.Unmarshal(e.agent.lastBody(), &in)
		out := make([]any, len(in.Items))
		for i, it := range in.Items {
			out[i] = map[string]any{"id": it["id"], "ok": true, "psk": it["passphrase"]}
		}
		writeJSON(w, 200, map[string]any{"items": out})
	})
	body := `{"replace":false,"items":[{"id":"a","passphrase":` + jq(plainA) + `},{"id":"b","passphrase_ref":"sec_ref"},{"id":"c","ssid":"lab-ssid"}]}`
	w := e.do("POST", "/api/v1/network/wifi/profiles/bulk", body)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())
	got := e.agent.last(t).jsonBody(t)
	items := got["items"].([]any)
	if got["replace"] != false || len(items) != 3 ||
		items[0].(map[string]any)["passphrase"] != plainA || items[1].(map[string]any)["passphrase"] != plainB ||
		items[2].(map[string]any)["passphrase"] != nil {
		t.Fatalf("agent body %v", got)
	}
	var out struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.Items[0]["passphrase_ref"] != "sec_1" || out.Items[1]["passphrase_ref"] != "sec_ref" || out.Items[2]["passphrase_ref"] != nil ||
		out.Items[0]["has_passphrase"] != true {
		t.Fatalf("response %v", out.Items)
	}

	// Bare array body.
	e.agent.on("POST /agent/v1/network/wifi/profiles/bulk", e.echo)
	w = e.do("POST", "/api/v1/network/wifi/profiles/bulk", `[{"id":"d","passphrase":`+jq(plainB)+`},{"id":"e"}]`)
	var arr []map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &arr)
	if w.Code != 200 || len(arr) != 2 || arr[0]["passphrase_ref"] != "sec_2" || arr[0]["has_passphrase"] != true {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())

	// Unchanged bulk passes through byte for byte.
	plain := `{"items":[{"id":"x"}]}`
	e.do("POST", "/api/v1/network/wifi/profiles/bulk", plain)
	if string(e.agent.last(t).Body) != plain {
		t.Fatalf("got %q", e.agent.last(t).Body)
	}
}

func TestWifiBulkLimits(t *testing.T) {
	e := newWifiEnv(t, nil)
	items := make([]string, MaxWifiBulk+1)
	for i := range items {
		items[i] = `{"passphrase":` + jq(plainA) + `}`
	}
	w := e.do("POST", "/api/v1/network/wifi/profiles/bulk", `{"items":[`+strings.Join(items, ",")+`]}`)
	if w.Code != 400 || e.vault.puts != 0 || e.agent.count() != 0 {
		t.Fatalf("%d puts=%d", w.Code, e.vault.puts)
	}
	for _, body := range []string{`[1]`, `{"items":5}`, `[`, `{"items":[{"passphrase_ref":"nope"}]}`} {
		if w := e.do("POST", "/api/v1/network/wifi/profiles/bulk", body); w.Code != 400 {
			t.Errorf("%s: %d", body, w.Code)
		}
	}
	// A failing item after a stored one reports the item and the stored refs.
	w = e.do("POST", "/api/v1/network/wifi/profiles/bulk", `{"profiles":[{"passphrase":`+jq(plainA)+`},{"passphrase_ref":"nope"}]}`)
	ce := decodeErr(t, w)
	if w.Code != 400 || ce.Details["item"] != float64(1) || ce.Details["passphrase_refs"] == nil {
		t.Fatalf("%d %v", w.Code, ce.Details)
	}
	e.noLeak(t, w.Body.String())
}

func TestWifiAgentErrorScrubbed(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.agent.on("POST /agent/v1/network/wifi/profiles", agentErr(409, contracts.ErrConflict, "bad passphrase "+plainA,
		map[string]any{"passphrase": plainA, "nested": map[string]any{"psk": "x"}}))
	w := e.do("POST", "/api/v1/network/wifi/profiles", `{"id":"home","passphrase":`+jq(plainA)+`}`)
	if w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())
	ce := decodeErr(t, w)
	if ce.Details["passphrase_ref"] != "sec_1" || ce.Details["has_passphrase"] != true || !strings.Contains(ce.Message, redacted) {
		t.Fatalf("%+v", ce)
	}
	// Non-envelope error bodies are redacted too.
	e.agent.on("POST /agent/v1/network/wifi/profiles", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("hostapd said " + plainB))
	})
	w = e.do("POST", "/api/v1/network/wifi/profiles", `{"passphrase":`+jq(plainB)+`}`)
	if w.Code != 500 {
		t.Fatal(w.Code)
	}
	e.noLeak(t, w.Body.String())
}

func TestWifiAgentUnreachableReturnsRef(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.srv.Close()
	w := e.do("POST", "/api/v1/network/wifi/profiles", `{"passphrase":`+jq(plainA)+`}`)
	if w.Code != 503 || decodeErr(t, w).Details["passphrase_ref"] != "sec_1" {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())
}

func TestWifiResponseEdgeCases(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.agent.on("GET /agent/v1/network/wifi/status", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("not json")) })
	if w := e.do("GET", "/api/v1/network/wifi/status", ""); w.Code != 500 {
		t.Fatal(w.Code)
	}
	e.agent.on("DELETE /agent/v1/network/wifi/profiles/a", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	if w := e.do("DELETE", "/api/v1/network/wifi/profiles/a", ""); w.Code != 204 || w.Body.Len() != 0 {
		t.Fatal(w.Code, w.Body.String())
	}
	e.agent.on("GET /agent/v1/network/wifi/scan", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte(" "), maxScrubBody+1))
	})
	if w := e.do("GET", "/api/v1/network/wifi/scan", ""); w.Code != 500 {
		t.Fatal(w.Code)
	}
}

func TestWifiAPSecrets(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.vault.vals["sec_ap"] = []byte(plainB)
	e.agent.on("POST /agent/v1/services/wifiap", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"spec": map[string]any{"id": "ap1", "ssid": "lab-ssid"}, "state": "running", "passphrase": "[redacted]"})
	})
	w := e.do("POST", "/api/v1/services/wifiap", `{"id":"ap1","ssid":"lab-ssid","passphrase_ref":"sec_ap","has_passphrase":true}`)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())
	got := e.agent.last(t).jsonBody(t)
	if got["passphrase"] != plainB || got["passphrase_ref"] != nil || got["has_passphrase"] != nil {
		t.Fatalf("agent must get plaintext only (it rejects unknown fields): %v", got)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["passphrase_ref"] != "sec_ap" || out["has_passphrase"] != true {
		t.Fatalf("response %v", out)
	}

	// Service AP: top-level plaintext; secret endpoint with a plaintext.
	e.do("POST", "/api/v1/services/service-ap", `{"ap":{"id":"s1","ssid":"lab-ssid"},"passphrase":`+jq(plainA)+`,"address":"192.0.2.1/24"}`)
	if got := e.agent.last(t).jsonBody(t); got["passphrase"] != plainA || got["passphrase_ref"] != nil || got["address"] != "192.0.2.1/24" {
		t.Fatalf("service-ap body %v", got)
	}
	if !strings.HasPrefix(e.vault.names[0], "wifi:service-ap:") {
		t.Fatalf("name %v", e.vault.names)
	}
	w = e.do("POST", "/api/v1/services/wifiap/ap1/secret", `{"passphrase":`+jq(plainB)+`}`)
	if got := e.agent.last(t).jsonBody(t); w.Code != 200 || got["passphrase"] != plainB {
		t.Fatalf("secret body %v", got)
	}
	if !strings.HasPrefix(e.vault.names[1], "wifi:wifiap:ap1:") {
		t.Fatalf("name %v", e.vault.names)
	}
	e.noLeak(t, w.Body.String())
	// Listing is scrubbed as well.
	e.agent.on("GET /agent/v1/services/wifiap", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"items": []any{map[string]any{"passphrase": plainA}}})
	})
	w = e.do("GET", "/api/v1/services/wifiap", "")
	e.noLeak(t, w.Body.String())
	if !strings.Contains(w.Body.String(), `"has_passphrase":true`) {
		t.Fatal(w.Body.String())
	}
}

func TestWifiRoamingNestedAP(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.agent.on("PUT /agent/v1/network/wifi/roaming", e.echo)
	w := e.do("PUT", "/api/v1/network/wifi/roaming", `{"enabled":true,"serve_ui":true,"fallback_ap":{"ssid":"lab-ssid","passphrase":`+jq(plainA)+`}}`)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())
	got := e.agent.last(t).jsonBody(t)
	ap := got["fallback_ap"].(map[string]any)
	if ap["passphrase"] != plainA || ap["passphrase_ref"] != "sec_1" || got["serve_ui"] != true {
		t.Fatalf("agent body %v", got)
	}
	if !strings.HasPrefix(e.vault.names[0], "wifi:wifi-roaming:lab-ssid:") {
		t.Fatalf("name %v", e.vault.names)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["fallback_ap"].(map[string]any)["passphrase_ref"] != "sec_1" || out["fallback_ap"].(map[string]any)["has_passphrase"] != true {
		t.Fatalf("response %v", out)
	}
}

func TestUIRouteParity(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.vault.vals["sec_7"] = []byte(plainB)
	// Legacy "vault:<id>" refs are accepted and normalized to the bare id.
	w := e.do("PUT", "/api/v1/services/wifiap/ap1", `{"ssid":"lab-ssid","passphrase_ref":"vault:sec_7"}`)
	if got := e.agent.last(t); w.Code != 200 || got.Path != "/agent/v1/services/wifiap/ap1" || got.jsonBody(t)["passphrase"] != plainB {
		t.Fatal(w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"passphrase_ref":"sec_7"`) {
		t.Fatal(w.Body.String())
	}
	e.noLeak(t, w.Body.String())
	if w := e.do("PUT", "/api/v1/network/wifi/profiles/p", `{"passphrase_ref":"vault:"}`); w.Code != 400 {
		t.Fatal(w.Code)
	}
	for _, p := range []string{"/api/v1/services/wifiap/ap1/activate", "/api/v1/services/wifiap/ap1/deactivate"} {
		if w := e.do("POST", p, `{}`); w.Code != 200 || e.agent.last(t).Path != strings.Replace(p, "/api/v1", "/agent/v1", 1) {
			t.Fatal(p, w.Code)
		}
	}
	e.do("GET", "/api/v1/network/transactions?state=pending", "")
	if got := e.agent.last(t); got.Query["state"][0] != "pending" {
		t.Fatalf("query %v", got.Query)
	}
}

func TestMgmtPeersHostPort(t *testing.T) {
	e := newWifiEnv(t, func(d *Deps) {
		d.MgmtPeers = func() []string {
			return []string{"192.0.2.7:51514", "[2001:db8::7]:443", "198.51.100.3", "[2001:db8::7]:80"}
		}
	})
	e.do("GET", "/api/v1/network/wifi/status", "")
	if v := e.agent.last(t).Header.Get(agentclient.HeaderMgmtPeers); v != "192.0.2.50,192.0.2.7,2001:db8::7,198.51.100.3" {
		t.Fatalf("peers %q", v)
	}
}

func TestSecretCallZeroes(t *testing.T) {
	e := newWifiEnv(t, nil)
	rt := route{method: "POST", public: "/network/wifi/profiles", secrets: secretOne, keepRef: true}
	r, _ := http.NewRequest("POST", "/", nil)
	sc := &secretCall{}
	in := []byte(`{"id":"x","passphrase":` + jq(plainA) + `}`)
	out, err := e.h.applySecrets(context.Background(), rt, r, in, sc)
	if err != nil || !bytes.Contains(out, []byte(jq(plainA))) {
		t.Fatalf("%s %v", out, err)
	}
	tracked := append([][]byte(nil), sc.wipe...)
	sc.done()
	for _, b := range append(tracked, in, out) {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("not zeroed: %q", b)
		}
	}
}

func TestQuoteUnquote(t *testing.T) {
	for _, s := range []string{"", "plain", `q"uo\te`, "tab\tnl\n\x01", "日本語", "emoji 😀", "</script>"} {
		q := quoteBytes([]byte(s))
		var back string
		if err := json.Unmarshal(q, &back); err != nil || back != s {
			t.Errorf("quote %q → %s (%v)", s, q, err)
		}
		std, _ := json.Marshal(s)
		u, err := unquoteBytes(std)
		if err != nil || string(u) != s {
			t.Errorf("unquote %s → %q %v", std, u, err)
		}
	}
	for in, want := range map[string]string{`"\/\b\f\r"`: "/\b\f\r", `"é😀"`: "é😀", `"\ud83d"`: "�", ` "x" `: "x"} {
		if u, err := unquoteBytes([]byte(in)); err != nil || string(u) != want {
			t.Errorf("%s → %q %v", in, u, err)
		}
	}
	for _, bad := range []string{`x`, `"`, `"a\"`, `"\x"`, `"\u12"`, `"\u12zz"`, "\"a\x01\"", `1`} {
		if _, err := unquoteBytes([]byte(bad)); err == nil {
			t.Errorf("%q: want error", bad)
		}
	}
}

func TestVaultNameAndHelpers(t *testing.T) {
	n := vaultName(route{public: "/network/wifi/profiles"}, "home\x00\x7f"+strings.Repeat("x", 200))
	if !strings.HasPrefix(n, "wifi:wifi-client:home") || len(n) > 128 || strings.ContainsAny(n, "\x00\x7f") {
		t.Fatalf("%q", n)
	}
	if a, b := vaultName(route{public: "/services/wifiap"}, ""), vaultName(route{public: "/services/wifiap"}, ""); a == b || !strings.HasPrefix(a, "wifi:wifiap:") {
		t.Fatalf("%q %q", a, b)
	}
	if err := withItem(errors.New("x"), 1); err.Error() != "x" {
		t.Fatal(err)
	}
	if err := withStoredRefs(errors.New("x"), &secretCall{stored: []string{"a"}}); err.Error() != "x" {
		t.Fatal(err)
	}
	if !isNull(json.RawMessage(" null ")) || isNull(json.RawMessage(`"a"`)) {
		t.Fatal("isNull")
	}
	if redactPlain([]byte("abc"), nil) == nil {
		t.Fatal("redact nil")
	}
	injectRefs(map[string]any{}, nil)
	injectRefs([]any{map[string]any{}}, &secretCall{any: true, bulk: true, refs: []string{"a", "b"}}) // length mismatch: no-op
}
