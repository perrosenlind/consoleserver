package wificlient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/dnsmasq"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/nat"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/wifiap"
)

func do(t *testing.T, mux *http.ServeMux, method, path, body string) (int, map[string]any) {
	t.Helper()
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
	var out map[string]any
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s %s: %v: %s", method, path, err, rec.Body)
		}
	}
	return rec.Code, out
}

func TestHTTPEndpoints(t *testing.T) {
	e := newEnv(t)
	e.nm.scan = readFixture(t, "scan.txt")
	mux := http.NewServeMux()
	e.m.Register(mux, httpx.AllowAll)

	code, out := do(t, mux, "POST", Base+"/profiles", `{"name":"Field","ssid":"Field-AP: 5G","security":"wpa2-psk","passphrase":"`+testPSK+`","hidden":true}`)
	if code != 201 {
		t.Fatal(code, out)
	}
	prof := out["profile"].(map[string]any)
	id := prof["id"].(string)
	if prof["has_passphrase"] != true || strings.Contains(mustJSON(out), testPSK) {
		t.Fatal(out)
	}
	if code, _ := do(t, mux, "POST", Base+"/profiles", `{"ssid":"x","bogus":1}`); code != 400 {
		t.Fatal(code)
	}
	if code, _ := do(t, mux, "POST", Base+"/profiles", `{"ssid":""}`); code != 400 {
		t.Fatal(code)
	}
	code, out = do(t, mux, "GET", Base+"/profiles", "")
	if code != 200 || len(out["items"].([]any)) != 2 || strings.Contains(mustJSON(out), testPSK) {
		t.Fatal(code, out)
	}
	if code, _ := do(t, mux, "GET", Base+"/profiles/"+id, ""); code != 200 {
		t.Fatal(code)
	}
	if code, _ := do(t, mux, "PUT", Base+"/profiles/"+id, `{"name":"Field","ssid":"Field-AP: 5G","priority":5}`); code != 200 {
		t.Fatal(code)
	}
	if code, _ := do(t, mux, "PUT", Base+"/profiles/"+id, `[`); code != 400 {
		t.Fatal(code)
	}
	code, out = do(t, mux, "POST", Base+"/profiles/bulk", `{"profiles":[{"name":"Site-A","ssid":"Site A","passphrase":"site-a-pass"},{"ssid":"Open-1","security":"none"}]}`)
	if code != 200 || len(out["items"].([]any)) != 2 {
		t.Fatal(code, out)
	}
	if code, _ := do(t, mux, "POST", Base+"/profiles/bulk", `{"profiles":[]}`); code != 400 {
		t.Fatal(code)
	}
	if code, _ := do(t, mux, "POST", Base+"/profiles/bulk", `x`); code != 400 {
		t.Fatal(code)
	}
	code, out = do(t, mux, "GET", Base+"/profiles/export", "")
	if code != 200 || len(out["profiles"].([]any)) != 3 || strings.Contains(mustJSON(out), "site-a-pass") {
		t.Fatal(code, out)
	}
	code, out = do(t, mux, "GET", Base+"/profiles", "")
	var ids []string
	for _, it := range out["items"].([]any) {
		p := it.(map[string]any)
		if p["managed"] == true {
			ids = append(ids, `"`+p["id"].(string)+`"`)
		}
	}
	if code, out := do(t, mux, "PUT", Base+"/profiles/order", `{"ids":[`+strings.Join(ids, ",")+`]}`); code != 200 {
		t.Fatal(code, out)
	}
	if code, _ := do(t, mux, "PUT", Base+"/profiles/order", `{"ids":[]}`); code != 400 {
		t.Fatal(code)
	}
	if code, _ := do(t, mux, "PUT", Base+"/profiles/order", `{`); code != 400 {
		t.Fatal(code)
	}
	// Connect on the management interface: pending transaction, confirm.
	code, out = do(t, mux, "POST", Base+"/profiles/"+id+"/connect", `{"revert_after":"30s"}`)
	if code != 200 || out["pending"] != true {
		t.Fatal(code, out)
	}
	txID := out["transaction"].(map[string]any)["id"].(string)
	code, out = do(t, mux, "GET", Base+"/transactions", "")
	if code != 200 || len(out["items"].([]any)) != 1 || strings.Contains(mustJSON(out), testPSK) {
		t.Fatal(code, out)
	}
	if code, _ := do(t, mux, "GET", Base+"/transactions/"+txID, ""); code != 200 {
		t.Fatal(code)
	}
	if code, out := do(t, mux, "POST", Base+"/transactions/"+txID+"/confirm", ""); code != 200 || out["state"] != "confirmed" {
		t.Fatal(code, out)
	}
	if code, _ := do(t, mux, "POST", Base+"/transactions/"+txID+"/revert", ""); code != 404 {
		t.Fatal(code)
	}
	if code, _ := do(t, mux, "GET", Base+"/transactions/nope", ""); code != 404 {
		t.Fatal(code)
	}
	code, out = do(t, mux, "POST", Base+"/profiles/"+id+"/disconnect", ``)
	if code != 200 || out["pending"] != true {
		t.Fatal(code, out)
	}
	txID = out["transaction"].(map[string]any)["id"].(string)
	if code, out := do(t, mux, "POST", Base+"/transactions/"+txID+"/revert", ""); code != 200 || out["state"] != "reverted" {
		t.Fatal(code, out)
	}
	if code, _ := do(t, mux, "POST", Base+"/profiles/"+id+"/connect", `{"x":1}`); code != 400 {
		t.Fatal(code)
	}
	if code, _ := do(t, mux, "POST", Base+"/profiles/"+id+"/disconnect", `{"x":1}`); code != 400 {
		t.Fatal(code)
	}
	if code, _ := do(t, mux, "POST", Base+"/profiles/"+netplanUUID+"/adopt", `{"x":1}`); code != 400 {
		t.Fatal(code)
	}
	if code, out := do(t, mux, "POST", Base+"/profiles/"+netplanUUID+"/adopt", `{"name":"LabNet"}`); code != 200 || out["profile"] == nil {
		t.Fatal(code, out)
	}
	// Delete: external -> 403, bad revert_after -> 400, managed -> 200.
	if code, _ := do(t, mux, "DELETE", Base+"/profiles/"+netplanUUID, ""); code != 403 {
		t.Fatal(code)
	}
	if code, _ := do(t, mux, "DELETE", Base+"/profiles/"+id+"?revert_after=soon", ""); code != 400 {
		t.Fatal(code)
	}
	if code, out := do(t, mux, "DELETE", Base+"/profiles/"+id+"?revert_after=30s", ""); code != 200 || out["applied"] != true {
		t.Fatal(code, out)
	}
	for _, p := range []string{"/interfaces", "/scan?interface=wlan0&rescan=no", "/status", "/roaming"} {
		if code, out := do(t, mux, "GET", Base+p, ""); code != 200 {
			t.Fatal(p, code, out)
		}
	}
	if code, _ := do(t, mux, "GET", Base+"/scan?rescan=bad", ""); code != 400 {
		t.Fatal(code)
	}
	code, out = do(t, mux, "PUT", Base+"/roaming", `{"fallback":`+mustJSON(fallbackCfg())+`,"ap_passphrase":"`+apPass+`"}`)
	if code != 200 || out["has_ap_passphrase"] != true || strings.Contains(mustJSON(out), apPass) {
		t.Fatal(code, out)
	}
	if code, _ := do(t, mux, "PUT", Base+"/roaming", `{"nope":1}`); code != 400 {
		t.Fatal(code)
	}
	// Authorization.
	deny := http.NewServeMux()
	e.m.Register(deny, httpx.AuthorizerFunc(func(*http.Request, string) error { return errors.New("no") }))
	if code, _ := do(t, deny, "GET", Base+"/profiles", ""); code != 403 {
		t.Fatal(code)
	}
	// nmcli failures surface as 503.
	e.nm.fail["connection show"] = errors.New("nm down")
	if code, _ := do(t, mux, "GET", Base+"/profiles", ""); code != 503 {
		t.Fatal(code)
	}
	e.nm.fail["device wifi list"] = errors.New("x")
	if code, out := do(t, mux, "GET", Base+"/scan", ""); code != 503 || out["error"] == nil {
		t.Fatal(code, out)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// TestWifiAPFallbackAdapter runs the adapter against the real wifiap,
// dnsmasq and nat managers (all on fakes).
func TestWifiAPFallbackAdapter(t *testing.T) {
	r, fs, clk := systest.NewRunner(), systest.NewFS(), systest.NewClock()
	nl := systest.NewNetlink(sys.Link{Name: "wlan0"})
	fs.Set(nat.DefaultForwardPath, "0\n")
	mgmt := sys.NewManagementSet()
	ap := wifiap.New(wifiap.Config{Runner: r, FS: fs, Mgmt: mgmt, Clock: clk, Log: quietLog(), ProfilesPath: "/var/lib/csd/netsvc/wifiap-profiles.json"})
	dm := dnsmasq.New(dnsmasq.Config{Runner: r, FS: fs, Netlink: nl, Mgmt: mgmt, Clock: clk, Log: quietLog()})
	nm, err := nat.New(nat.Config{Runner: r, FS: fs})
	if err != nil {
		t.Fatal(err)
	}
	sap := wifiap.NewServiceAPs(wifiap.ServiceAPConfig{AP: ap, DNSMasq: dm, NAT: nm, Netlink: nl, Log: quietLog()})
	t.Cleanup(func() { sap.Close(context.Background()); ap.Close(); dm.Close() })
	f := NewWifiAPFallback(ap, sap)
	cfg := fallbackCfg()
	if err := f.Validate(cfg); err == nil {
		t.Fatal("missing AP profile must fail validation")
	}
	if _, err := ap.PutProfile(wifiap.Spec{ID: "field-ap", Interface: "wlan1", SSID: "Field-AP", Channel: 6, Country: "SE"}); err != nil {
		t.Fatal(err)
	}
	if err := f.Validate(cfg); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := f.Start(ctx, cfg, "wlan0", apPass); err != nil {
		t.Fatal(err)
	}
	if got := f.RadioAP("wlan0"); got != f.APID() || f.APID() != "sap-csd-fallback" {
		t.Fatal(got)
	}
	l, _ := nl.LinkByName("wlan0")
	if len(l.Addrs) != 1 || l.Addrs[0] != netip.MustParsePrefix("192.0.2.1/24") {
		t.Fatal(l.Addrs)
	}
	if err := f.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	if f.RadioAP("wlan0") != "" {
		t.Fatal("still running")
	}
	cfg.APProfile = "missing"
	if err := f.Start(ctx, cfg, "wlan0", apPass); err == nil {
		t.Fatal("want error")
	}
	_ = time.Second
}
