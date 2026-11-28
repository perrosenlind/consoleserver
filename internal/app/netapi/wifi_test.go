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

// fakeVault implements SecretWriter and SecretResolver (ids and
// "name:<name>" references); names are unique like the real vault.
type fakeVault struct {
	mu       sync.Mutex
	vals     map[string][]byte
	kinds    map[string]string
	byName   map[string]string
	names    []string
	puts     int
	putErr   error
	resolved [][]byte // slices handed out by Bytes (checked for zeroing)
}

func newVault() *fakeVault {
	return &fakeVault{vals: map[string][]byte{}, kinds: map[string]string{}, byName: map[string]string{}}
}

func (v *fakeVault) PutSecret(_ context.Context, name, kind string, value []byte) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.puts++
	if v.putErr != nil {
		return "", v.putErr
	}
	if _, dup := v.byName[name]; dup {
		return "", contracts.Errf(contracts.ErrConflict, "a secret with this name exists")
	}
	id := fmt.Sprintf("sec_%d", v.puts)
	v.vals[id] = append([]byte(nil), value...)
	v.kinds[id] = kind
	v.byName[name] = id
	v.names = append(v.names, name)
	return id, nil
}

func (v *fakeVault) Bytes(_ context.Context, ref string) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if n, ok := strings.CutPrefix(ref, "name:"); ok {
		ref = v.byName[n]
	}
	b, ok := v.vals[ref]
	if !ok {
		return nil, contracts.Errf(contracts.ErrNotFound, "secret not found")
	}
	out := append([]byte(nil), b...)
	v.resolved = append(v.resolved, out)
	return out, nil
}

// replacingVault adds SecretReplacer.
type replacingVault struct{ *fakeVault }

func (v replacingVault) ReplaceSecret(ctx context.Context, name, kind string, value []byte) (string, error) {
	v.mu.Lock()
	id, ok := v.byName[name]
	if ok {
		v.vals[id] = append([]byte(nil), value...)
	}
	v.mu.Unlock()
	if ok {
		return id, nil
	}
	return v.PutSecret(ctx, name, kind, value)
}

// fakeUI implements FallbackUIStore.
type fakeUI struct {
	mu  sync.Mutex
	on  bool
	err error
}

func (f *fakeUI) FallbackServeUI(context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.on, f.err
}

func (f *fakeUI) SetFallbackServeUI(_ context.Context, on bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return f.err
	}
	f.on = on
	return nil
}

// Plaintexts used by the tests; the first needs JSON escaping.
const (
	plainA = `s3cr3t"pa\ss-A`
	plainB = "lab-passphrase-B"
	uuid1  = "aaaaaaaa-0000-4000-8000-000000000001"
)

func jq(s string) string { b, _ := json.Marshal(s); return string(b) }

type wifiEnv struct {
	*env
	vault *fakeVault
	ui    *fakeUI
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
	v, ui := newVault(), &fakeUI{}
	buf, mu := &bytes.Buffer{}, &sync.Mutex{}
	e := newEnv(t, func(d *Deps) {
		d.Secrets, d.SecretResolver, d.FallbackUI = v, v, ui
		d.Logger = slog.New(slog.NewJSONHandler(lockedBuf{mu, buf}, &slog.HandlerOptions{Level: slog.LevelDebug}))
		if mod != nil {
			mod(d)
		}
	})
	return &wifiEnv{env: e, vault: v, ui: ui, logs: buf, logMu: mu}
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
	for _, k := range []string{`"passphrase":`, `"ap_passphrase":`, `"psk":`} {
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

// changeResult answers like wificlient: ChangeResult with the profile,
// echoing the passphrase as a hostile agent would.
func (e *wifiEnv) changeResult(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		var in map[string]any
		_ = json.Unmarshal(e.agent.lastBody(), &in)
		writeJSON(w, status, map[string]any{"applied": true, "pending": false,
			"profile": map[string]any{"id": uuid1, "ssid": in["ssid"], "psk": in["passphrase"], "managed": true}})
	}
}

func TestWifiRoutesMapped(t *testing.T) {
	e := newWifiEnv(t, nil)
	m := e.h.Routes()
	for k, want := range map[string]string{
		"GET /api/v1/network/wifi/interfaces":                   "",
		"GET /api/v1/network/wifi/scan":                         "",
		"GET /api/v1/network/wifi/status":                       "",
		"GET /api/v1/network/wifi/profiles":                     "",
		"POST /api/v1/network/wifi/profiles":                    "",
		"POST /api/v1/network/wifi/profiles/bulk":               "",
		"GET /api/v1/network/wifi/profiles/export":              "",
		"PUT /api/v1/network/wifi/profiles/order":               "",
		"GET /api/v1/network/wifi/profiles/{id}":                "",
		"PUT /api/v1/network/wifi/profiles/{id}":                "",
		"DELETE /api/v1/network/wifi/profiles/{id}":             "",
		"POST /api/v1/network/wifi/profiles/{id}/connect":       "",
		"POST /api/v1/network/wifi/profiles/{id}/disconnect":    "",
		"POST /api/v1/network/wifi/profiles/{id}/adopt":         "",
		"GET /api/v1/network/wifi/roaming":                      "",
		"PUT /api/v1/network/wifi/roaming":                      "",
		"GET /api/v1/network/wifi/transactions":                 "",
		"GET /api/v1/network/wifi/transactions/{id}":            "",
		"POST /api/v1/network/wifi/transactions/{id}/confirm":   "",
		"POST /api/v1/network/wifi/transactions/{id}/revert":    "",
		"GET /api/v1/services/wifiap/profiles":                  "",
		"GET /api/v1/services/wifiap/profiles/{id}":             "",
		"PUT /api/v1/services/wifiap/profiles/{id}":             "",
		"DELETE /api/v1/services/wifiap/profiles/{id}":          "",
		"POST /api/v1/services/wifiap/profiles/{id}/activate":   "",
		"POST /api/v1/services/wifiap/profiles/{id}/deactivate": "",
		"PUT /api/v1/services/wifiap/{id}":                      "/agent/v1/services/wifiap/profiles/{id}",
		"POST /api/v1/services/wifiap/{id}/activate":            "/agent/v1/services/wifiap/profiles/{id}/activate",
		"POST /api/v1/services/wifiap/{id}/deactivate":          "/agent/v1/services/wifiap/profiles/{id}/deactivate",
		"POST /api/v1/network/transactions/{id}/confirm":        "/agent/v1/network/transactions/{id}/confirm",
	} {
		if want == "" {
			want = "/agent/v1" + strings.TrimPrefix(strings.SplitN(k, " ", 2)[1], "/api/v1")
		}
		if m[k] != want {
			t.Errorf("Routes[%q] = %q, want %q", k, m[k], want)
		}
	}
	// Order is not swallowed by /profiles/{id}; mgmt headers pass.
	w := e.do("PUT", "/api/v1/network/wifi/profiles/order", `{"ids":["`+uuid1+`"]}`)
	got := e.agent.last(t)
	if w.Code != 200 || got.Path != "/agent/v1/network/wifi/profiles/order" {
		t.Fatalf("%d %s", w.Code, got.Path)
	}
	if got.Header.Get(agentclient.HeaderMgmtPeers) != "192.0.2.50" || got.Header.Get(agentclient.HeaderPrincipal) == "" {
		t.Fatalf("headers %v", got.Header)
	}
	// Guarded changes: 202 ChangeResult with a pending transaction passes unchanged.
	cr := map[string]any{"applied": true, "pending": true, "transaction": map[string]any{"id": "wtx-1", "state": "pending"}}
	e.agent.on("POST /agent/v1/network/wifi/profiles/"+uuid1+"/connect", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 202, cr) })
	w = e.do("POST", "/api/v1/network/wifi/profiles/"+uuid1+"/connect", `{"interface":"wlan0","revert_after":"90s"}`)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 202 || out["pending"] != true || out["transaction"].(map[string]any)["id"] != "wtx-1" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	// Scan keeps the agent's own query names.
	e.do("GET", "/api/v1/network/wifi/scan?interface=wlan0&rescan=yes&evil=1", "")
	if got := e.agent.last(t); got.Query["interface"][0] != "wlan0" || got.Query["rescan"][0] != "yes" || got.Query["evil"] != nil {
		t.Fatalf("scan %+v", got.Query)
	}
	e.do("DELETE", "/api/v1/network/wifi/profiles/"+uuid1+"?revert_after=60s", "")
	if got := e.agent.last(t); got.Query["revert_after"][0] != "60s" {
		t.Fatalf("delete %+v", got.Query)
	}
}

func TestWifiProfilePlaintext(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.agent.on("POST /agent/v1/network/wifi/profiles", e.changeResult(201))
	body := `{"name":"home","ssid":"lab-ssid","security":"wpa2-psk","passphrase":` + jq(plainA) + `,"has_passphrase":false}`
	w := e.do("POST", "/api/v1/network/wifi/profiles", body)
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())
	got := e.agent.last(t).jsonBody(t)
	if got["passphrase"] != plainA || got["passphrase_ref"] != nil || got["has_passphrase"] != nil || got["ssid"] != "lab-ssid" {
		t.Fatalf("agent body %v", got)
	}
	if string(e.vault.vals["sec_1"]) != plainA || e.vault.kinds["sec_1"] != "wifi_psk" || !strings.HasPrefix(e.vault.names[0], "wifi:wifi-client:home:") {
		t.Fatalf("vault %v %v %v", e.vault.vals, e.vault.kinds, e.vault.names)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	p := out["profile"].(map[string]any)
	if out["passphrase_ref"] != "sec_1" || p["passphrase_ref"] != "sec_1" || p["has_passphrase"] != true || out["applied"] != true {
		t.Fatalf("response %v", out)
	}
}

func TestWifiProfileRefOnly(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.vault.vals["sec_9"] = []byte(plainB)
	e.agent.on("PUT /agent/v1/network/wifi/profiles/"+uuid1, e.changeResult(200))
	w := e.do("PUT", "/api/v1/network/wifi/profiles/"+uuid1, `{"ssid":"lab-ssid","passphrase_ref":"vault:sec_9"}`)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())
	if e.vault.puts != 0 {
		t.Fatal("ref path must not store a secret")
	}
	if got := e.agent.last(t).jsonBody(t); got["passphrase"] != plainB || got["passphrase_ref"] != nil {
		t.Fatalf("agent body %v", got)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["profile"].(map[string]any)["passphrase_ref"] != "sec_9" {
		t.Fatalf("response %v", out)
	}
	for _, b := range e.vault.resolved {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatalf("resolved plaintext not zeroed: %q", b)
		}
	}
	// Adopt with a ref works the same way.
	e.do("POST", "/api/v1/network/wifi/profiles/"+uuid1+"/adopt", `{"name":"LabNet","passphrase_ref":"sec_9"}`)
	if got := e.agent.last(t).jsonBody(t); got["passphrase"] != plainB || got["passphrase_ref"] != nil || got["name"] != "LabNet" {
		t.Fatalf("adopt body %v", got)
	}
}

func TestWifiScrubResponses(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.agent.on("GET /agent/v1/network/wifi/profiles", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"items": []any{
			map[string]any{"id": uuid1, "has_passphrase": true, "password": ""},
			map[string]any{"id": "b", "spec": map[string]any{"psk": plainB}},
		}})
	})
	w := e.do("GET", "/api/v1/network/wifi/profiles", "")
	e.noLeak(t, w.Body.String())
	var out struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.Items[0]["has_passphrase"] != true || out.Items[1]["spec"].(map[string]any)["has_passphrase"] != true {
		t.Fatalf("%v", out.Items)
	}
}

func TestWifiNoPassphrasePassThrough(t *testing.T) {
	e := newWifiEnv(t, func(d *Deps) { d.Secrets, d.SecretResolver = nil, nil })
	body := `{"ssid":"lab-ssid", "priority":3}`
	w := e.do("PUT", "/api/v1/network/wifi/profiles/"+uuid1, body)
	if w.Code != 200 || string(e.agent.last(t).Body) != body {
		t.Fatalf("%d agent got %q", w.Code, e.agent.last(t).Body)
	}
	// null / empty passphrase is not a secret; an empty ref is dropped.
	w = e.do("PUT", "/api/v1/network/wifi/profiles/"+uuid1, `{"passphrase":null,"passphrase_ref":""}`)
	if got := e.agent.last(t).jsonBody(t); w.Code != 200 || len(got) != 1 {
		t.Fatal(w.Code, got)
	}
}

func TestWifiVaultMissing(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(*Deps)
		path string
		body string
	}{
		{"no writer", func(d *Deps) { d.Secrets = nil }, "/api/v1/network/wifi/profiles", `{"passphrase":` + jq(plainA) + `}`},
		{"no resolver", func(d *Deps) { d.SecretResolver = nil }, "/api/v1/network/wifi/profiles", `{"passphrase_ref":"sec_1"}`},
		{"neither, bulk", func(d *Deps) { d.Secrets, d.SecretResolver = nil, nil }, "/api/v1/network/wifi/profiles/bulk", `{"profiles":[{"passphrase":` + jq(plainA) + `}]}`},
		{"ap profile", func(d *Deps) { d.Secrets = nil }, "/api/v1/services/wifiap/profiles/field-ap/activate", `{"passphrase":` + jq(plainA) + `}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newWifiEnv(t, tc.mod)
			w := e.do("POST", tc.path, tc.body)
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
		path, body, field string
	}{
		{"/api/v1/network/wifi/profiles", `{"passphrase":"x1234567","passphrase_ref":"sec_1"}`, "passphrase"},
		{"/api/v1/network/wifi/profiles", `{"passphrase":12345678}`, "passphrase"},
		{"/api/v1/network/wifi/profiles", `{"passphrase_ref":5}`, "passphrase_ref"},
		{"/api/v1/network/wifi/profiles", `{"passphrase_ref":"sec_missing"}`, "passphrase_ref"},
		{"/api/v1/network/wifi/profiles", `{"passphrase_ref":"vault:"}`, "passphrase_ref"},
		{"/api/v1/network/wifi/profiles", `[1,2]`, ""},
	} {
		w := e.do("POST", tc.path, tc.body)
		if w.Code != 400 {
			t.Errorf("%s: %d %s", tc.body, w.Code, w.Body.String())
			continue
		}
		if ce := decodeErr(t, w); tc.field != "" && ce.Details["field"] != tc.field {
			t.Errorf("%s: details %v", tc.body, ce.Details)
		}
	}
	for _, body := range []string{
		`{"ap_passphrase":"x1234567","ap_passphrase_ref":"sec_1"}`,
		`{"serve_ui":"yes"}`,
		`{"fallback":{"serve_ui":1}}`,
	} {
		if w := e.do("PUT", "/api/v1/network/wifi/roaming", body); w.Code != 400 {
			t.Errorf("%s: %d %s", body, w.Code, w.Body.String())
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
	// wificlient: Page<BulkItem{name, id?, error?}> in request order.
	e.agent.on("POST /agent/v1/network/wifi/profiles/bulk", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Profiles []map[string]any `json:"profiles"`
		}
		_ = json.Unmarshal(e.agent.lastBody(), &in)
		out := make([]any, len(in.Profiles))
		for i, it := range in.Profiles {
			item := map[string]any{"name": it["name"], "id": fmt.Sprintf("uuid-%d", i)}
			if i == 2 {
				item = map[string]any{"name": it["name"], "error": map[string]any{"code": "invalid_argument", "message": "bad " + fmt.Sprint(it["passphrase"])}}
			}
			out[i] = item
		}
		writeJSON(w, 200, map[string]any{"items": out})
	})
	body := `{"profiles":[{"name":"a","passphrase":` + jq(plainA) + `},{"name":"b","passphrase_ref":"sec_ref"},{"name":"c","passphrase":` + jq(plainB) + `},{"name":"d","ssid":"lab-ssid"}]}`
	w := e.do("POST", "/api/v1/network/wifi/profiles/bulk", body)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())
	got := e.agent.last(t).jsonBody(t)
	items := got["profiles"].([]any)
	if len(items) != 4 || items[0].(map[string]any)["passphrase"] != plainA || items[1].(map[string]any)["passphrase"] != plainB ||
		items[1].(map[string]any)["passphrase_ref"] != nil || items[3].(map[string]any)["passphrase"] != nil {
		t.Fatalf("agent body %v", got)
	}
	var out struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out.Items[0]["passphrase_ref"] != "sec_1" || out.Items[1]["passphrase_ref"] != "sec_ref" || out.Items[2]["passphrase_ref"] != "sec_2" ||
		out.Items[3]["passphrase_ref"] != nil || out.Items[3]["has_passphrase"] != nil || out.Items[0]["has_passphrase"] != true {
		t.Fatalf("response %v", out.Items)
	}

	// Bare array body.
	e.agent.on("POST /agent/v1/network/wifi/profiles/bulk", e.echo)
	w = e.do("POST", "/api/v1/network/wifi/profiles/bulk", `[{"name":"e","passphrase":`+jq(plainB)+`},{"name":"f"}]`)
	var arr []map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &arr)
	if w.Code != 200 || len(arr) != 2 || arr[0]["passphrase_ref"] != "sec_3" || arr[0]["has_passphrase"] != true {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())

	// Unchanged bulk passes through byte for byte.
	plain := `{"profiles":[{"name":"x"}]}`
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
	w := e.do("POST", "/api/v1/network/wifi/profiles/bulk", `{"profiles":[`+strings.Join(items, ",")+`]}`)
	if w.Code != 400 || e.vault.puts != 0 || e.agent.count() != 0 {
		t.Fatalf("%d puts=%d", w.Code, e.vault.puts)
	}
	for _, body := range []string{`[1]`, `{"profiles":5}`, `[`, `{"profiles":[{"passphrase_ref":"nope"}]}`} {
		if w := e.do("POST", "/api/v1/network/wifi/profiles/bulk", body); w.Code != 400 {
			t.Errorf("%s: %d", body, w.Code)
		}
	}
	// A failing item after a stored one reports the item and the stored refs.
	w = e.do("POST", "/api/v1/network/wifi/profiles/bulk", `{"items":[{"passphrase":`+jq(plainA)+`},{"passphrase_ref":"nope"}]}`)
	ce := decodeErr(t, w)
	if w.Code != 400 || ce.Details["item"] != float64(1) || ce.Details["passphrase_refs"] == nil {
		t.Fatalf("%d %v", w.Code, ce.Details)
	}
	e.noLeak(t, w.Body.String())
}

func TestWifiAgentErrorScrubbed(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.agent.on("POST /agent/v1/network/wifi/profiles", agentErr(409, contracts.ErrConflict, "bad passphrase "+plainA,
		map[string]any{"passphrase": plainA, "reason": "radio_busy", "nested": map[string]any{"psk": "x"}}))
	w := e.do("POST", "/api/v1/network/wifi/profiles", `{"name":"home","passphrase":`+jq(plainA)+`}`)
	if w.Code != 409 {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())
	ce := decodeErr(t, w)
	if ce.Details["passphrase_ref"] != "sec_1" || ce.Details["reason"] != "radio_busy" || ce.Details["has_passphrase"] != true || !strings.Contains(ce.Message, redacted) {
		t.Fatalf("%+v", ce)
	}
	// Non-envelope error bodies are redacted too.
	e.agent.on("POST /agent/v1/network/wifi/profiles", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("nmcli said " + plainB))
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
	e.agent.on("DELETE /agent/v1/services/wifiap/profiles/a", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	if w := e.do("DELETE", "/api/v1/services/wifiap/profiles/a", ""); w.Code != 204 || w.Body.Len() != 0 {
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
	if got := e.agent.last(t).jsonBody(t); got["passphrase"] != plainA || got["address"] != "192.0.2.1/24" {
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
}

func TestAPProfileSecrets(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.agent.on("PUT /agent/v1/services/wifiap/profiles/field-ap", e.echo)
	// The agent stores AP profiles without a passphrase: it stays in the vault.
	w := e.do("PUT", "/api/v1/services/wifiap/profiles/field-ap", `{"id":"field-ap","ssid":"lab-ssid","country":"SE","channel":6,"passphrase":`+jq(plainA)+`}`)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())
	if got := e.agent.last(t).jsonBody(t); got["passphrase"] != nil || got["ssid"] != "lab-ssid" {
		t.Fatalf("agent body %v", got)
	}
	if e.vault.names[0] != APSecretName("field-ap") {
		t.Fatalf("names %v", e.vault.names)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["passphrase_ref"] != "sec_1" || out["has_passphrase"] != true {
		t.Fatalf("response %v", out)
	}
	// Activate without a passphrase fills it in from the profile's secret
	// (also through the settings-UI alias).
	for _, p := range []string{"/api/v1/services/wifiap/profiles/field-ap/activate", "/api/v1/services/wifiap/field-ap/activate"} {
		w = e.do("POST", p, `{"persistent":true}`)
		got := e.agent.last(t)
		if w.Code != 200 || got.Path != "/agent/v1/services/wifiap/profiles/field-ap/activate" || got.jsonBody(t)["passphrase"] != plainA {
			t.Fatalf("%s: %d %v", p, w.Code, got.jsonBody(t))
		}
		e.noLeak(t, w.Body.String())
	}
	// Unknown profile: forwarded as is (the agent answers 400).
	e.do("POST", "/api/v1/services/wifiap/profiles/other/activate", `{}`)
	if got := e.agent.last(t).jsonBody(t); got["passphrase"] != nil {
		t.Fatalf("%v", got)
	}
	// A second passphrase without a replacing vault is a conflict.
	w = e.do("PUT", "/api/v1/services/wifiap/field-ap", `{"ssid":"lab-ssid","passphrase":`+jq(plainB)+`}`)
	if w.Code != 409 || decodeErr(t, w).Details["field"] != "passphrase" {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())

	// With SecretReplacer the stored passphrase is replaced in place.
	rv := replacingVault{newVault()}
	e2 := newWifiEnv(t, func(d *Deps) { d.Secrets, d.SecretResolver = rv, rv })
	for _, p := range []string{plainA, plainB} {
		if w := e2.do("PUT", "/api/v1/services/wifiap/profiles/field-ap", `{"passphrase":`+jq(p)+`}`); w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if len(rv.names) != 1 || string(rv.vals[rv.byName[APSecretName("field-ap")]]) != plainB {
		t.Fatalf("%v", rv.names)
	}
	e2.do("POST", "/api/v1/services/wifiap/profiles/field-ap/deactivate", "")
	if got := e2.agent.last(t); got.Path != "/agent/v1/services/wifiap/profiles/field-ap/deactivate" || len(got.Body) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestWifiRoaming(t *testing.T) {
	e := newWifiEnv(t, nil)
	// wificlient answers PUT with RoamingStatus.
	e.agent.on("PUT /agent/v1/network/wifi/roaming", func(w http.ResponseWriter, _ *http.Request) {
		var in map[string]any
		_ = json.Unmarshal(e.agent.lastBody(), &in)
		writeJSON(w, 200, map[string]any{"config": map[string]any{"fallback": in["fallback"]}, "has_ap_passphrase": in["ap_passphrase"] != nil,
			"phase": "client", "fallback_active": false, "ap_passphrase": in["ap_passphrase"]})
	})
	// The AP profile passphrase was stored earlier.
	if w := e.do("PUT", "/api/v1/services/wifiap/profiles/field-ap", `{"passphrase":`+jq(plainA)+`}`); w.Code != 200 {
		t.Fatal(w.Code)
	}
	w := e.do("PUT", "/api/v1/network/wifi/roaming", `{"fallback":{"enabled":true,"interface":"wlan0","ap_profile":"field-ap","address":"192.0.2.1/24","serve_ui":true}}`)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	e.noLeak(t, w.Body.String())
	got := e.agent.last(t).jsonBody(t)
	fb := got["fallback"].(map[string]any)
	if got["ap_passphrase"] != plainA || fb["serve_ui"] != nil || fb["ap_profile"] != "field-ap" {
		t.Fatalf("agent body %v", got)
	}
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if !e.ui.on || out["serve_ui"] != true || out["config"].(map[string]any)["fallback"].(map[string]any)["serve_ui"] != true || out["has_ap_passphrase"] != true {
		t.Fatalf("response %v (ui %v)", out, e.ui.on)
	}
	// Explicit plaintext: stored under the AP profile name, forwarded once.
	w = e.do("PUT", "/api/v1/network/wifi/roaming", `{"fallback":{"enabled":true,"ap_profile":"site-ap"},"serve_ui":false,"ap_passphrase":`+jq(plainB)+`}`)
	if got := e.agent.last(t).jsonBody(t); w.Code != 200 || got["ap_passphrase"] != plainB || got["serve_ui"] != nil || e.ui.on {
		t.Fatalf("%d %v", w.Code, got)
	}
	if e.vault.names[1] != APSecretName("site-ap") || !strings.Contains(w.Body.String(), `"ap_passphrase_ref":"sec_2"`) {
		t.Fatalf("%v %s", e.vault.names, w.Body.String())
	}
	e.noLeak(t, w.Body.String())
	// Disabled fallback: no lookup.
	e.do("PUT", "/api/v1/network/wifi/roaming", `{"fallback":{"enabled":false,"ap_profile":"field-ap"}}`)
	if got := e.agent.last(t).jsonBody(t); got["ap_passphrase"] != nil {
		t.Fatalf("%v", got)
	}
	// GET adds the stored opt-in.
	e.ui.on = true
	e.agent.on("GET /agent/v1/network/wifi/roaming", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"config": map[string]any{"fallback": map[string]any{"enabled": true}}})
	})
	w = e.do("GET", "/api/v1/network/wifi/roaming", "")
	if !strings.Contains(w.Body.String(), `"serve_ui":true`) {
		t.Fatal(w.Body.String())
	}
	// Store failures.
	e.ui.err = errors.New("db down")
	if w := e.do("PUT", "/api/v1/network/wifi/roaming", `{"serve_ui":true}`); w.Code != 503 {
		t.Fatal(w.Code)
	}
	if w := e.do("GET", "/api/v1/network/wifi/roaming", ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	// No store: serve_ui cannot be set.
	e3 := newWifiEnv(t, func(d *Deps) { d.FallbackUI = nil })
	if w := e3.do("PUT", "/api/v1/network/wifi/roaming", `{"fallback":{"serve_ui":true}}`); w.Code != 503 || decodeErr(t, w).Details["component"] != "settings" {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestTransactionsMerged(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.agent.on("GET /agent/v1/network/transactions", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"items": []any{map[string]any{"id": "tx-1", "state": "pending"}, "junk"}})
	})
	e.agent.on("GET /agent/v1/network/wifi/transactions", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"items": []any{map[string]any{"id": "wtx-1", "state": "pending", "interface": "wlan0"}}})
	})
	var out struct {
		Items []map[string]any `json:"items"`
	}
	w := e.do("GET", "/api/v1/network/transactions?state=pending", "")
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 200 || len(out.Items) != 2 || out.Items[0]["kind"] != "iface" || out.Items[1]["kind"] != "wifi" || out.Items[1]["id"] != "wtx-1" {
		t.Fatal(w.Code, w.Body.String())
	}
	if h := e.agent.last(t).Header; h.Get(agentclient.HeaderMgmtPeers) != "192.0.2.50" {
		t.Fatal("mgmt peers not forwarded")
	}
	w = e.do("GET", "/api/v1/network/transactions?state=confirmed", "")
	out.Items = nil
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if len(out.Items) != 0 {
		t.Fatal(w.Body.String())
	}
	// An agent without Wi-Fi support still lists interface transactions.
	e.agent.on("GET /agent/v1/network/wifi/transactions", agentErr(404, contracts.ErrNotFound, "no route", nil))
	w = e.do("GET", "/api/v1/network/transactions", "")
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if w.Code != 200 || len(out.Items) != 1 {
		t.Fatal(w.Body.String())
	}
	for _, h := range []http.HandlerFunc{
		agentErr(500, contracts.ErrInternal, "boom", nil),
		func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("nope")) },
		func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte(" "), maxScrubBody+1))
		},
	} {
		e.agent.on("GET /agent/v1/network/transactions", h)
		if w := e.do("GET", "/api/v1/network/transactions", ""); w.Code != 500 {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	e.srv.Close()
	if w := e.do("GET", "/api/v1/network/transactions", ""); w.Code != 503 {
		t.Fatal(w.Code)
	}
	e4 := newEnv(t, func(d *Deps) { d.Agent = nil })
	if w := e4.do("GET", "/api/v1/network/transactions", ""); w.Code != 503 {
		t.Fatal(w.Code)
	}
}

func TestTransactionRouting(t *testing.T) {
	e := newWifiEnv(t, nil)
	for _, tc := range []struct{ public, agent string }{
		{"/api/v1/network/transactions/wtx-1/confirm", "/agent/v1/network/wifi/transactions/wtx-1/confirm"},
		{"/api/v1/network/changes/wtx-1/revert", "/agent/v1/network/wifi/transactions/wtx-1/revert"},
		{"/api/v1/network/transactions/tx-1/confirm", "/agent/v1/network/transactions/tx-1/confirm"},
		{"/api/v1/network/wifi/transactions/wtx-1/revert", "/agent/v1/network/wifi/transactions/wtx-1/revert"},
	} {
		if w := e.do("POST", tc.public, ""); w.Code != 200 || e.agent.last(t).Path != tc.agent {
			t.Errorf("%s → %s (%d)", tc.public, e.agent.last(t).Path, w.Code)
		}
	}
	// Unknown prefix: iface first, then Wi-Fi on 404.
	e.agent.on("GET /agent/v1/network/transactions/legacy-1", agentErr(404, contracts.ErrNotFound, "no such transaction", nil))
	n := e.agent.count()
	if w := e.do("GET", "/api/v1/network/transactions/legacy-1", ""); w.Code != 200 || e.agent.last(t).Path != "/agent/v1/network/wifi/transactions/legacy-1" || e.agent.count() != n+2 {
		t.Fatal(w.Code, e.agent.last(t).Path)
	}
	if w := e.do("GET", "/api/v1/network/transactions/bad..id", ""); w.Code != 400 {
		t.Fatal(w.Code)
	}
}

func TestFallbackAPHost(t *testing.T) {
	e := newWifiEnv(t, nil)
	e.agent.on("GET /agent/v1/network/wifi/roaming", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"config": map[string]any{"fallback": map[string]any{"enabled": true, "address": "192.0.2.1/24"}},
			"fallback_active": true, "fallback_address": "192.0.2.1/24"})
	})
	ctx := context.Background()
	if h, ok, err := e.h.FallbackAPHost(ctx); err != nil || ok || h != "" {
		t.Fatalf("not opted in: %q %v %v", h, ok, err)
	}
	e.ui.on = true
	if h, ok, err := e.h.FallbackAPHost(ctx); err != nil || !ok || h != "192.0.2.1" {
		t.Fatalf("%q %v %v", h, ok, err)
	}
	e.agent.on("GET /agent/v1/network/wifi/roaming", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"config": map[string]any{"fallback": map[string]any{"enabled": false}}})
	})
	if _, ok, err := e.h.FallbackAPHost(ctx); err != nil || ok {
		t.Fatal(ok, err)
	}
	e.ui.err = errors.New("db down")
	if _, ok, err := e.h.FallbackAPHost(ctx); err == nil || ok {
		t.Fatal("want store error")
	}
	e.ui.err = nil
	e.srv.Close()
	if _, ok, err := e.h.FallbackAPHost(ctx); err == nil || ok {
		t.Fatal("want agent error")
	}
	noUI := newWifiEnv(t, func(d *Deps) { d.FallbackUI = nil })
	if _, ok, err := noUI.h.FallbackAPHost(ctx); err != nil || ok {
		t.Fatal(ok, err)
	}
	noAgent := newWifiEnv(t, func(d *Deps) { d.Agent = nil })
	if _, _, err := noAgent.h.FallbackAPHost(ctx); err == nil {
		t.Fatal("want error")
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
	in := []byte(`{"name":"x","passphrase":` + jq(plainA) + `}`)
	out, err := e.h.applySecrets(context.Background(), rt, r, in, sc)
	if err != nil || !bytes.Contains(out, []byte(jq(plainA))) || !bytes.Contains(out, []byte(`"passphrase_ref":"sec_1"`)) {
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
	if n := vaultName(route{public: "/network/wifi/roaming"}, ""); !strings.HasPrefix(n, "wifi:wifi-roaming:") {
		t.Fatal(n)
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
	injectRefs(map[string]any{}, route{}, nil)
	injectRefs([]any{map[string]any{}}, route{}, &secretCall{any: true, bulk: true, refs: []string{"a", "b"}}) // length mismatch: no-op
	injectRefs("x", route{}, &secretCall{any: true, refs: []string{"a"}})
	injectServeUI("x", true)
	if pk, rk, hk := (route{secretKey: "ap_passphrase"}).secretKeys(); pk != "ap_passphrase" || rk != "ap_passphrase_ref" || hk != "has_ap_passphrase" {
		t.Fatal(pk, rk, hk)
	}
}
