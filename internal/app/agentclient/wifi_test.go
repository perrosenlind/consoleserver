package agentclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// roamingJSON is a wificlient.RoamingStatus as the agent returns it.
const roamingJSON = `{"config":{"fallback":{"enabled":true,"interface":"wlan0","ap_profile":"field-ap","address":"192.0.2.1/24","after":"2m0s"}},
"has_ap_passphrase":true,"phase":"ap","connected":false,"fallback_active":true,"fallback_interface":"wlan0",
"fallback_address":"192.0.2.1/24","concurrent_ap_station":false,"candidates":[],"would_win":"aaaaaaaa-0000-4000-8000-000000000001"}`

func TestWifiRoaming(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/agent/v1/network/wifi/roaming" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(roamingJSON))
	}))
	defer srv.Close()
	c, err := New(srv.URL, nil, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	r, err := c.WifiRoaming(context.Background())
	if err != nil || !r.Config.Fallback.Enabled || r.Config.Fallback.APProfile != "field-ap" || !r.FallbackActive ||
		r.Phase != "ap" || !r.HasAPPassphrase || r.FallbackInterface != "wlan0" {
		t.Fatalf("%+v %v", r, err)
	}
	if a, ok := r.APHost(); !ok || a.String() != "192.0.2.1" {
		t.Fatalf("host %v %v", a, ok)
	}
	// The agent never reports serve_ui: never ok (fail-safe).
	if h, ok, err := c.FallbackAPHost(context.Background()); err != nil || ok || h != "" {
		t.Fatalf("%q %v %v", h, ok, err)
	}
	srv.Close()
	if _, _, err := c.FallbackAPHost(context.Background()); err == nil {
		t.Fatal("want error")
	}
	if _, err := c.WifiRoaming(context.Background()); err == nil {
		t.Fatal("want error on closed agent")
	}
}

func TestFallbackAPHostOptedIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"config":{"fallback":{"enabled":true,"serve_ui":true,"address":"192.0.2.1/24"}}}`))
	}))
	defer srv.Close()
	c, _ := New(srv.URL, nil, srv.Client())
	if h, ok, err := c.FallbackAPHost(context.Background()); err != nil || !ok || h != "192.0.2.1" {
		t.Fatalf("%q %v %v", h, ok, err)
	}
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"config":{"fallback":{"enabled":false,"serve_ui":true}}}`))
	})
	if _, ok, err := c.FallbackAPHost(context.Background()); err != nil || ok {
		t.Fatal(ok, err)
	}
}

func TestRoamingAPHost(t *testing.T) {
	on := func(status, cfg string) Roaming {
		r := Roaming{FallbackAddress: status}
		r.Config.Fallback = RoamingFallback{Enabled: true, Address: cfg}
		return r
	}
	for _, tc := range []struct {
		name string
		r    Roaming
		want string
	}{
		{"active", on("192.0.2.1/24", "198.51.100.1/24"), "192.0.2.1"},
		{"configured only", on("", "198.51.100.1/24"), "198.51.100.1"},
		{"bare", on("", "198.51.100.2"), "198.51.100.2"},
		{"bad", on("nope", ""), ""},
		{"none", on("", ""), ""},
		{"disabled", Roaming{FallbackAddress: "192.0.2.1/24"}, ""},
	} {
		a, ok := tc.r.APHost()
		if (tc.want == "") == ok || (ok && a.String() != tc.want) {
			t.Errorf("%s: %v %v", tc.name, a, ok)
		}
	}
}
