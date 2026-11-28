package settingsapi

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestSoIPValidate(t *testing.T) {
	ok := SerialOverIP{Enabled: true, Protocol: SoIPRFC2217, BindAddress: "192.0.2.10", Port: 7001, MaxClients: 2}
	cases := []struct {
		name string
		mod  func(*SerialOverIP)
		want string
	}{
		{"ok", func(*SerialOverIP) {}, ""},
		{"raw v6", func(s *SerialOverIP) { s.Protocol = SoIPRaw; s.BindAddress = "[2001:db8::1]" }, ""},
		{"hostname", func(s *SerialOverIP) { s.BindAddress = "csd.example.test" }, ""},
		{"disabled empty", func(s *SerialOverIP) { *s = SerialOverIP{Protocol: SoIPRaw, MaxClients: 1} }, ""},
		{"wildcard allowed", func(s *SerialOverIP) { s.BindAddress = "0.0.0.0"; s.AllowAny = true }, ""},
		{"protocol", func(s *SerialOverIP) { s.Protocol = "ssh" }, "protocol"},
		{"clients 0", func(s *SerialOverIP) { s.MaxClients = 0 }, "max_clients"},
		{"clients 33", func(s *SerialOverIP) { s.MaxClients = 33 }, "max_clients"},
		{"port", func(s *SerialOverIP) { s.Port = 0 }, "port"},
		{"port big", func(s *SerialOverIP) { s.Port = 65536 }, "port"},
		{"disabled bad port", func(s *SerialOverIP) { s.Enabled = false; s.Port = -1 }, "port"},
		{"no bind", func(s *SerialOverIP) { s.BindAddress = "" }, "required"},
		{"host:port", func(s *SerialOverIP) { s.BindAddress = "192.0.2.10:7001" }, "without port"},
		{"wildcard", func(s *SerialOverIP) { s.BindAddress = "0.0.0.0" }, "allow_any"},
		{"wildcard v6", func(s *SerialOverIP) { s.BindAddress = "::" }, "allow_any"},
		{"bad host", func(s *SerialOverIP) { s.BindAddress = "a b" }, "invalid host"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := ok
			c.mod(&s)
			err := s.Validate()
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v want %q", err, c.want)
			}
		})
	}
}

func TestSoIPConflicts(t *testing.T) {
	a := SerialOverIP{Enabled: true, BindAddress: "192.0.2.10", Port: 7001}
	cases := []struct {
		b    SerialOverIP
		want bool
	}{
		{SerialOverIP{Enabled: true, BindAddress: "192.0.2.10", Port: 7001}, true},
		{SerialOverIP{Enabled: true, BindAddress: "::ffff:192.0.2.10", Port: 7001}, true},
		{SerialOverIP{Enabled: true, BindAddress: "0.0.0.0", Port: 7001}, true},
		{SerialOverIP{Enabled: true, BindAddress: "192.0.2.11", Port: 7001}, false},
		{SerialOverIP{Enabled: true, BindAddress: "192.0.2.10", Port: 7002}, false},
		{SerialOverIP{Enabled: false, BindAddress: "192.0.2.10", Port: 7001}, false},
	}
	for _, c := range cases {
		if got := a.conflicts(c.b); got != c.want {
			t.Errorf("%+v: %v", c.b, got)
		}
	}
}

func soipEnv(t *testing.T, rl SerialOverIPReloader) *env {
	return newEnv(t, func(d *Deps) {
		d.Adapters = fakeAdapters{"a1": true, "a2": true}
		d.SoIPReloader = rl
	})
}

func TestSoIPRoutes(t *testing.T) {
	rl := &fakeReloader{}
	e := soipEnv(t, rl)
	var s SerialOverIP
	r := e.do("GET", "/api/v1/adapters/a1/serial-over-ip", nil, "")
	r.decode(t, &s)
	if r.code != 200 || s.Enabled || s.Protocol != SoIPRaw || s.MaxClients != 1 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	in := SerialOverIP{Enabled: true, Protocol: SoIPRFC2217, BindAddress: "192.0.2.10", Port: 7001, MaxClients: 4}
	r = e.do("PUT", "/api/v1/adapters/a1/serial-over-ip", in, "")
	if r.code != 200 || !strings.Contains(string(r.body), `"broker_reload":"ok"`) || rl.n != 1 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	var stored SerialOverIP
	if ok, err := e.h.getSetting(t.Context(), SoIPKey("a1"), &stored); !ok || err != nil || stored != in {
		t.Fatalf("stored %+v %v", stored, err)
	}
	r = e.do("GET", "/api/v1/adapters/a1/serial-over-ip", nil, "")
	r.decode(t, &s)
	if s != in {
		t.Fatalf("%+v", s)
	}
	// same adapter again: no self-conflict
	if r := e.do("PUT", "/api/v1/adapters/a1/serial-over-ip", in, ""); r.code != 200 {
		t.Fatalf("re-put: %d", r.code)
	}
	// other adapter on the same endpoint: conflict
	if r := e.do("PUT", "/api/v1/adapters/a2/serial-over-ip", in, ""); r.code != 409 || !strings.Contains(string(r.body), "a1") {
		t.Fatalf("conflict: %d %s", r.code, r.body)
	}
	in.Port = 7002
	if r := e.do("PUT", "/api/v1/adapters/a2/serial-over-ip", in, ""); r.code != 200 {
		t.Fatalf("other port: %d", r.code)
	}
	// unrelated / malformed settings are ignored by the conflict scan
	_ = e.db.Settings().Set(t.Context(), "adapters.zz.serial_over_ip", "not an object")
	_ = e.db.Settings().Set(t.Context(), "app.other", 1)
	in.Port = 7003
	if r := e.do("PUT", "/api/v1/adapters/a2/serial-over-ip", in, ""); r.code != 200 {
		t.Fatalf("scan: %d %s", r.code, r.body)
	}
	rl.err = errors.New("broker down")
	if r := e.do("PUT", "/api/v1/adapters/a2/serial-over-ip", in, ""); r.code != 200 || !strings.Contains(string(r.body), `"broker_reload":"failed"`) {
		t.Fatalf("reload failed: %d %s", r.code, r.body)
	}
}

func TestSoIPErrors(t *testing.T) {
	e := soipEnv(t, nil)
	ok := SerialOverIP{Enabled: true, Protocol: SoIPRaw, BindAddress: "192.0.2.10", Port: 7001, MaxClients: 1}
	if r := e.do("GET", "/api/v1/adapters/missing/serial-over-ip", nil, ""); r.code != 404 {
		t.Fatalf("get missing: %d", r.code)
	}
	if r := e.do("GET", "/api/v1/adapters/boom/serial-over-ip", nil, ""); r.code != 500 {
		t.Fatalf("get boom: %d", r.code)
	}
	if r := e.do("PUT", "/api/v1/adapters/missing/serial-over-ip", ok, ""); r.code != 404 {
		t.Fatalf("put missing: %d", r.code)
	}
	if r := e.do("PUT", "/api/v1/adapters/a1/serial-over-ip", `{"protocol":"raw","max_clients":1,"x":1}`, ""); r.code != 400 {
		t.Fatalf("unknown field: %d", r.code)
	}
	bad := ok
	bad.BindAddress = "0.0.0.0"
	if r := e.do("PUT", "/api/v1/adapters/a1/serial-over-ip", bad, ""); r.code != 400 {
		t.Fatalf("wildcard: %d", r.code)
	}
	r := e.do("PUT", "/api/v1/adapters/a1/serial-over-ip", ok, "")
	if r.code != 200 || !strings.Contains(string(r.body), `"broker_reload":"not_supported"`) {
		t.Fatalf("nil reloader: %d %s", r.code, r.body)
	}
	_ = e.db.Close()
	if r := e.do("GET", "/api/v1/adapters/a1/serial-over-ip", nil, ""); r.code != 500 {
		t.Fatalf("db get: %d", r.code)
	}
	if r := e.do("PUT", "/api/v1/adapters/a1/serial-over-ip", ok, ""); r.code != 500 {
		t.Fatalf("db put: %d", r.code)
	}
	ok.Enabled = false
	if r := e.do("PUT", "/api/v1/adapters/a1/serial-over-ip", ok, ""); r.code != 500 {
		t.Fatalf("db put disabled: %d", r.code)
	}
}

func TestSoIPDBAdapters(t *testing.T) {
	e := newEnv(t, nil) // default AdapterGetter is the DB
	a := &contracts.Adapter{Identity: contracts.AdapterIdentity{Key: "usb:0403:6001:FT000001"}}
	if err := e.db.Adapters().Create(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if r := e.do("GET", "/api/v1/adapters/"+a.ID+"/serial-over-ip", nil, ""); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if r := e.do("GET", "/api/v1/adapters/nope/serial-over-ip", nil, ""); r.code != 404 {
		t.Fatalf("%d", r.code)
	}
}
