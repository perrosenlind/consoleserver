package agentclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestWifiRoaming(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/agent/v1/network/wifi/roaming" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"enabled":true,"serve_ui":true,"active":true,"ap_address":"192.0.2.1/24","interface":"wlan0","ssid":"lab-ssid","has_passphrase":true,"passphrase_ref":"sec_x"}`))
	}))
	defer srv.Close()
	c, err := New(srv.URL, nil, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.WifiRoaming(context.Background())
	if err != nil || !r.Enabled || !r.ServeUI || !r.Active || r.SSID != "lab-ssid" || !r.HasPassphrase || r.PassphraseRef != "sec_x" {
		t.Fatalf("%+v %v", r, err)
	}
	if a, ok := r.ServeAddr(); !ok || a.String() != "192.0.2.1" {
		t.Fatalf("serve addr %v %v", a, ok)
	}
	if h, ok, err := c.FallbackAPHost(context.Background()); err != nil || !ok || h != "192.0.2.1" {
		t.Fatalf("host %q %v %v", h, ok, err)
	}
	srv.Close()
	if _, _, err := c.FallbackAPHost(context.Background()); err == nil {
		t.Fatal("want error")
	}
	if _, err := c.WifiRoaming(context.Background()); err == nil {
		t.Fatal("want error on closed agent")
	}
}

func TestRoamingServeAddr(t *testing.T) {
	with := func(addr string) Roaming {
		return Roaming{Enabled: true, Active: true, ServeUI: true, APAddress: addr}
	}
	for _, tc := range []struct {
		name string
		r    Roaming
		want string
	}{
		{"cidr", with("192.0.2.1/24"), "192.0.2.1"},
		{"bare", with("198.51.100.1"), "198.51.100.1"},
		{"bad", with("nope"), ""},
		{"empty", with(""), ""},
		{"not opted in", Roaming{Enabled: true, Active: true, APAddress: "192.0.2.1/24"}, ""},
		{"inactive", Roaming{Enabled: true, ServeUI: true, APAddress: "192.0.2.1/24"}, ""},
		{"disabled", Roaming{Active: true, ServeUI: true, APAddress: "192.0.2.1/24"}, ""},
	} {
		a, ok := tc.r.ServeAddr()
		if (tc.want == "") == ok || (ok && a.String() != tc.want) {
			t.Errorf("%s: %v %v", tc.name, a, ok)
		}
	}
}

func TestRoamingNestedShape(t *testing.T) {
	var r Roaming
	err := json.Unmarshal([]byte(`{"fallback":{"enabled":true,"serve_ui":true,"address_cidr":"192.0.2.1/24","interface":"wlan0","ssid":"lab-ssid","ap_profile_id":"ap1","timeout_s":60},"status":{"state":"fallback_ap"}}`), &r)
	if err != nil || !r.Enabled || !r.ServeUI || !r.Active || r.APAddress != "192.0.2.1/24" || r.Interface != "wlan0" || r.SSID != "lab-ssid" {
		t.Fatalf("%+v %v", r, err)
	}
	r = Roaming{}
	_ = json.Unmarshal([]byte(`{"enabled":false,"fallback":{"enabled":true},"status":{"state":"client","ap_address":"198.51.100.1"}}`), &r)
	if !r.Enabled || r.Active || r.ServeUI || r.APAddress != "198.51.100.1" {
		t.Fatalf("%+v", r)
	}
	if err := json.Unmarshal([]byte(`[]`), &r); err == nil {
		t.Fatal("want error")
	}
}

func TestFallbackAPHostNotOptedIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"enabled":true,"serve_ui":false,"active":true,"ap_address":"192.0.2.1/24"}`))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, nil, srv.Client())
	if h, ok, err := c.FallbackAPHost(context.Background()); err != nil || ok || h != "" {
		t.Fatalf("%q %v %v", h, ok, err)
	}
	// Opted in but not up: FallbackAPHost is ok, ServeAddr is not.
	r := Roaming{Enabled: true, ServeUI: true, APAddress: "192.0.2.1/24"}
	if _, ok := r.apHost(); !ok {
		t.Fatal("apHost")
	}
	if _, ok := r.ServeAddr(); ok {
		t.Fatal("ServeAddr needs active")
	}
}
