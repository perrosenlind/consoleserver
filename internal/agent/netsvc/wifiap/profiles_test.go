package wifiap

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const profPath = "/var/lib/csd/netsvc/wifiap-profiles.json"

func profSpec(id, ifc string) Spec {
	return Spec{ID: id, Interface: ifc, SSID: "Field-AP-" + id, Channel: 6, Country: "se"}
}

func errCode(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestAPProfiles(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	m := New(Config{Runner: e.r, FS: e.fs, Clock: e.clk, Store: e.st, ProfilesPath: profPath, MaxAPs: 4})
	t.Cleanup(m.Close)
	if _, err := m.PutProfile(Spec{ID: "bad id"}); errCode(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := m.PutProfile(profSpec("sap-x", "wlan0")); errCode(err) != contracts.ErrInvalid {
		t.Fatal("reserved prefix", err)
	}
	for _, id := range []string{"site-a", "site-b", "other"} {
		ifc := "wlan0"
		if id == "other" {
			ifc = "wlan1"
		}
		if _, err := m.PutProfile(profSpec(id, ifc)); err != nil {
			t.Fatal(err)
		}
	}
	if e.fs.Mode(profPath) != 0o600 {
		t.Fatal("mode")
	}
	if l := m.ListProfiles(); len(l) != 3 || l[0].Spec.ID != "other" || l[0].Spec.Country != "SE" || l[0].Active {
		t.Fatalf("%+v", l)
	}
	// Activate a: runs. Activate b on the same radio: a stops, b runs.
	if _, err := m.ActivateProfile(ctx, "site-a", ActivateRequest{Passphrase: "short"}); errCode(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := m.ActivateProfile(ctx, "site-a", ActivateRequest{Passphrase: "site-ap-pass"}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ActivateProfile(ctx, "other", ActivateRequest{Passphrase: "site-ap-pass", Persistent: ptrBool(true)}); err != nil {
		t.Fatal(err)
	}
	st, err := m.ActivateProfile(ctx, "site-b", ActivateRequest{Passphrase: "site-ap-pass"})
	if err != nil || st.Spec.ID != "site-b" {
		t.Fatal(st, err)
	}
	a, _ := m.GetProfile("site-a")
	b, _ := m.GetProfile("site-b")
	o, _ := m.GetProfile("other")
	if a.Active || !b.Active || !o.Active || m.RadioAP("wlan0") != "site-b" || m.RadioAP("wlan2") != "" {
		t.Fatalf("a=%+v b=%+v o=%+v", a, b, o)
	}
	if sp, ok := e.st.Get(Kind, "other"); !ok || !sp.Persistent {
		t.Fatal("persistent activation not stored")
	}
	if err := m.DeleteProfile("site-b"); errCode(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	if err := m.DeactivateProfile(ctx, "site-b"); err != nil {
		t.Fatal(err)
	}
	if err := m.DeactivateProfile(ctx, "site-b"); errCode(err) != contracts.ErrNotFound {
		t.Fatal("not running", err)
	}
	if _, err := m.GetProfile("site-b"); err != nil {
		t.Fatal("deactivation must keep the profile", err)
	}
	if err := m.DeleteProfile("site-b"); err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{m.DeleteProfile("site-b"), m.DeactivateProfile(ctx, "nope")} {
		if errCode(err) != contracts.ErrNotFound {
			t.Fatal(err)
		}
	}
	if _, err := m.ActivateProfile(ctx, "nope", ActivateRequest{}); errCode(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := m.GetProfile("nope"); errCode(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := m.ProfileSpec("nope"); err == nil {
		t.Fatal("want error")
	}
	if s, err := m.ProfileSpec("site-a"); err != nil || s.SSID != "Field-AP-site-a" {
		t.Fatal(s, err)
	}
	// Reload from disk.
	m2 := New(Config{Runner: e.r, FS: e.fs, ProfilesPath: profPath})
	defer m2.Close()
	if len(m2.ListProfiles()) != 2 {
		t.Fatal(m2.ListProfiles())
	}
	// A service AP on the interface blocks activation.
	e.fs.Set("/x.json", "{bad")
	m3 := New(Config{Runner: e.r, FS: e.fs, ProfilesPath: "/x.json"})
	defer m3.Close()
	if len(m3.ListProfiles()) != 0 {
		t.Fatal("corrupt file must be ignored")
	}
	// Profiles disabled.
	m4 := New(Config{Runner: e.r, FS: e.fs})
	defer m4.Close()
	if _, err := m4.PutProfile(profSpec("a", "wlan0")); errCode(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	if err := m4.DeleteProfile("a"); errCode(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	// Limit and write failure.
	for i := 0; i < MaxProfiles; i++ {
		_, _ = m.PutProfile(profSpec(fmt.Sprintf("p%02d", i), "wlan0"))
	}
	if _, err := m.PutProfile(profSpec("one-too-many", "wlan0")); errCode(err) != contracts.ErrResourceLimit {
		t.Fatal(err)
	}
	e.fs.FailWrite[profPath] = errors.New("ro")
	if _, err := m.PutProfile(profSpec("site-a", "wlan1")); err == nil {
		t.Fatal("want error")
	}
	if s, _ := m.ProfileSpec("site-a"); s.Interface != "wlan0" {
		t.Fatal("failed put must roll back")
	}
	if _, err := m.PutProfile(profSpec("brand-new", "wlan0")); err == nil {
		t.Fatal("want error")
	}
	if err := m.DeleteProfile("site-a"); err == nil {
		t.Fatal("want error")
	}
	if _, err := m.GetProfile("site-a"); err != nil {
		t.Fatal("failed delete must roll back")
	}
}

func TestAPProfileBlockedByServiceAP(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	// e.ap has no ProfilesPath; use a manager with profiles for the AP and
	// start a service AP through it by hand.
	m := New(Config{Runner: e.r, FS: e.fs, Clock: e.clk, ProfilesPath: profPath})
	t.Cleanup(m.Close)
	if _, err := m.PutProfile(profSpec("site-a", "wlan0")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.StartInternal(ctx, Spec{ID: "sap-lab", Interface: "wlan0", SSID: "Lab", Channel: 1, Country: "SE"}, "lab-ap-pass"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ActivateProfile(ctx, "site-a", ActivateRequest{Passphrase: "site-ap-pass"}); errCode(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
}

func TestAPProfilesHTTP(t *testing.T) {
	e := newEnv(t)
	m := New(Config{Runner: e.r, FS: e.fs, Clock: e.clk, ProfilesPath: profPath})
	t.Cleanup(m.Close)
	mux := http.NewServeMux()
	m.Register(mux, httpx.AllowAll)
	call := func(method, path, body string) int {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		if strings.Contains(rec.Body.String(), "site-ap-pass") {
			t.Fatal("passphrase echoed")
		}
		return rec.Code
	}
	checks := []struct {
		method, path, body string
		want               int
	}{
		{"PUT", Base + "/profiles/site-a", `{"interface":"wlan0","ssid":"Field-AP","channel":6,"country":"SE"}`, 200},
		{"PUT", Base + "/profiles/site-a", `{"id":"other","interface":"wlan0","ssid":"Field-AP","channel":6,"country":"SE"}`, 400},
		{"PUT", Base + "/profiles/site-a", `{"bogus":1}`, 400},
		{"GET", Base + "/profiles", "", 200},
		{"GET", Base + "/profiles/site-a", "", 200},
		{"GET", Base + "/profiles/nope", "", 404},
		{"POST", Base + "/profiles/site-a/activate", `{"passphrase":"site-ap-pass"}`, 200},
		{"POST", Base + "/profiles/site-a/activate", `{"x":1}`, 400},
		{"GET", Base + "/site-a", "", 200},
		{"POST", Base + "/profiles/site-a/deactivate", "", 204},
		{"DELETE", Base + "/profiles/site-a", "", 204},
		{"DELETE", Base + "/profiles/site-a", "", 404},
	}
	for _, c := range checks {
		if got := call(c.method, c.path, c.body); got != c.want {
			t.Errorf("%s %s = %d want %d", c.method, c.path, got, c.want)
		}
	}
}

func ptrBool(b bool) *bool { return &b }
