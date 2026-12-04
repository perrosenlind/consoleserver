package settingsapi

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestACMEValidate(t *testing.T) {
	base := ACME{DirectoryURL: "https://acme.example.test/directory", Email: "ops@example.test",
		Domains: []string{"csd.example.test"}, Challenge: ChallengeHTTP01, Enabled: true}
	many := make([]string, MaxACMEDomains+1)
	for i := range many {
		many[i] = "a.example.test"
	}
	cases := []struct {
		name string
		mod  func(*ACME)
		want string
	}{
		{"ok", func(*ACME) {}, ""},
		{"disabled empty", func(a *ACME) { *a = ACME{Challenge: ChallengeHTTP01} }, ""},
		{"wildcard dns", func(a *ACME) { a.Challenge = ChallengeDNS01Hook; a.Domains = []string{"*.example.test"} }, ""},
		{"http url", func(a *ACME) { a.DirectoryURL = "http://acme.example.test" }, "directory_url"},
		{"no url enabled", func(a *ACME) { a.DirectoryURL = "" }, "directory_url"},
		{"bad url", func(a *ACME) { a.DirectoryURL = "https://" }, "directory_url"},
		{"email", func(a *ACME) { a.Email = "Ops <ops@example.test>" }, "email"},
		{"email garbage", func(a *ACME) { a.Email = "nope" }, "email"},
		{"challenge", func(a *ACME) { a.Challenge = "tls-alpn-01" }, "challenge"},
		{"no domains", func(a *ACME) { a.Domains = nil }, "domains"},
		{"too many", func(a *ACME) { a.Domains = many }, "at most"},
		{"wildcard http", func(a *ACME) { a.Domains = []string{"*.example.test"} }, "dns-01-hook"},
		{"ip", func(a *ACME) { a.Domains = []string{"192.0.2.10"} }, "DNS name"},
		{"single label", func(a *ACME) { a.Domains = []string{"localhost"} }, "DNS name"},
		{"dup", func(a *ACME) { a.Domains = []string{"a.example.test", "A.example.test"} }, "duplicate"},
		{"ca_pem garbage", func(a *ACME) { a.CAPEM = "not a pem" }, "ca_pem"},
		{"ca_pem too big", func(a *ACME) { a.CAPEM = strings.Repeat("x", MaxACMECAPEMSize+1) }, "ca_pem"},
		{"ca_pem ok", func(a *ACME) { a.CAPEM = testCAPEM(t) }, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := base
			a.Domains = append([]string(nil), base.Domains...)
			c.mod(&a)
			err := a.Validate()
			if c.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestACMERoutes(t *testing.T) {
	e := newEnv(t, nil)
	var a ACME
	r := e.do("GET", "/api/v1/settings/acme", nil, "")
	r.decode(t, &a)
	if r.code != 200 || a.Challenge != ChallengeHTTP01 || a.Domains == nil || a.Enabled {
		t.Fatalf("%d %s", r.code, r.body)
	}
	in := ACME{DirectoryURL: "https://acme.example.test/dir", Domains: []string{"csd.example.test"}, Challenge: ChallengeHTTP01, Enabled: true}
	if r := e.do("PUT", "/api/v1/settings/acme", in, ""); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	r = e.do("GET", "/api/v1/settings/acme", nil, "")
	r.decode(t, &a)
	if !a.Enabled || a.Domains[0] != "csd.example.test" {
		t.Fatalf("%+v", a)
	}
	if r := e.do("PUT", "/api/v1/settings/acme", `{"challenge":"x"}`, ""); r.code != 400 {
		t.Fatalf("invalid: %d", r.code)
	}
	if r := e.do("PUT", "/api/v1/settings/acme", `{"challenge":"http-01","extra":1}`, ""); r.code != 400 {
		t.Fatalf("unknown: %d", r.code)
	}
	if r := e.do("PUT", "/api/v1/settings/acme", `{"challenge":"http-01"}`, ""); r.code != 200 || !strings.Contains(string(r.body), `"domains":[]`) {
		t.Fatalf("minimal: %d %s", r.code, r.body)
	}
	_ = e.db.Close()
	if r := e.do("GET", "/api/v1/settings/acme", nil, ""); r.code != 500 {
		t.Fatalf("db: %d", r.code)
	}
	if r := e.do("PUT", "/api/v1/settings/acme", in, ""); r.code != 500 {
		t.Fatalf("db: %d", r.code)
	}
}

func TestGeneralValidate(t *testing.T) {
	cases := []struct {
		g    General
		want string
	}{
		{General{Timezone: "Europe/Stockholm", ScrollbackDefault: 100}, ""},
		{General{Timezone: "UTC", ScrollbackDefault: 100000}, ""},
		{General{Timezone: "", ScrollbackDefault: 1000}, "timezone"},
		{General{Timezone: "Mars/Olympus", ScrollbackDefault: 1000}, "timezone"},
		{General{Timezone: "Local", ScrollbackDefault: 1000}, "timezone"},
		{General{Timezone: strings.Repeat("a", 65), ScrollbackDefault: 1000}, "timezone"},
		{General{Timezone: "UTC", ScrollbackDefault: 99}, "scrollback_default"},
		{General{Timezone: "UTC", ScrollbackDefault: 200000}, ""},
		{General{Timezone: "UTC", ScrollbackDefault: 200001}, "scrollback_default"},
	}
	for _, c := range cases {
		err := c.g.Validate()
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%+v: got %v want %q", c.g, err, c.want)
		}
	}
}

func TestGeneralRoutes(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.DefaultTimezone = "Europe/Stockholm" })
	g, err := e.h.General(t.Context())
	if err != nil || g.Timezone != "Europe/Stockholm" || g.ScrollbackDefault != DefaultScrollback {
		t.Fatalf("%+v %v", g, err)
	}
	r := e.do("GET", "/api/v1/settings/general", nil, "")
	if r.code != 200 || !strings.Contains(string(r.body), "Europe/Stockholm") {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if g.CriticalConfirmation != "phrase_run" {
		t.Fatalf("default mode %q", g.CriticalConfirmation)
	}
	in := General{Timezone: "America/New_York", DisplayMS: true, ScrollbackDefault: 5000, CriticalConfirmation: "phrase_device"}
	if r := e.do("PUT", "/api/v1/settings/general", in, ""); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	// An older client omitting the field gets the default; a bad value is refused.
	if r := e.do("PUT", "/api/v1/settings/general", General{Timezone: "UTC", ScrollbackDefault: 5000}, ""); r.code != 200 {
		t.Fatalf("omitted %d %s", r.code, r.body)
	}
	if g, _ := e.h.General(t.Context()); g.CriticalConfirmation != "phrase_run" {
		t.Fatalf("omitted -> %q", g.CriticalConfirmation)
	}
	if r := e.do("PUT", "/api/v1/settings/general", General{Timezone: "UTC", ScrollbackDefault: 5000, CriticalConfirmation: "nope"}, ""); r.code != 400 {
		t.Fatalf("bad mode %d", r.code)
	}
	if r := e.do("PUT", "/api/v1/settings/general", in, ""); r.code != 200 {
		t.Fatalf("%d", r.code)
	}
	if g, _ := e.h.General(t.Context()); g != in {
		t.Fatalf("%+v", g)
	}
	if r := e.do("PUT", "/api/v1/settings/general", General{Timezone: "Nope/Nope", ScrollbackDefault: 5000}, ""); r.code != 400 {
		t.Fatalf("invalid: %d", r.code)
	}
	if r := e.do("PUT", "/api/v1/settings/general", "[]", ""); r.code != 400 {
		t.Fatalf("not object: %d", r.code)
	}
	_ = e.db.Close()
	if r := e.do("GET", "/api/v1/settings/general", nil, ""); r.code != 500 {
		t.Fatalf("db: %d", r.code)
	}
	if r := e.do("PUT", "/api/v1/settings/general", in, ""); r.code != 500 {
		t.Fatalf("db: %d", r.code)
	}
}

func testCAPEM(t *testing.T) string {
	t.Helper()
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
}
