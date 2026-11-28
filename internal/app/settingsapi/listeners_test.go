package settingsapi

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

var initial = []Listener{
	{Service: "web", Address: "192.0.2.10:443", TLS: TLSSelfSigned},
	{Service: "mcp", Address: "192.0.2.11:8443", TLS: TLSSelfSigned},
}

func TestValidateListeners(t *testing.T) {
	ok := Listener{Service: "web", Address: "192.0.2.10:443", TLS: TLSSelfSigned}
	many := make([]Listener, MaxListeners+1)
	cases := []struct {
		name string
		ls   []Listener
		want string // substring of error, "" = valid
	}{
		{"ok", []Listener{ok}, ""},
		{"hostname", []Listener{{Service: "api", Address: "csd.example.test:443", TLS: TLSACME}}, ""},
		{"uploaded", []Listener{{Service: "web", Address: "[2001:db8::1]:443", TLS: TLSUploaded}}, ""},
		{"plain loopback", []Listener{{Service: "web", Address: "127.0.0.1:8080", TLS: TLSPlain}}, ""},
		{"wildcard allowed", []Listener{{Service: "web", Address: "0.0.0.0:443", TLS: TLSSelfSigned, AllowAny: true}}, ""},
		{"empty", nil, "at least one"},
		{"too many", many, "at most"},
		{"service", []Listener{{Service: "x", Address: "192.0.2.10:443", TLS: TLSSelfSigned}}, "service"},
		{"no port", []Listener{{Service: "web", Address: "192.0.2.10", TLS: TLSSelfSigned}}, "host:port"},
		{"port zero", []Listener{{Service: "web", Address: "192.0.2.10:0", TLS: TLSSelfSigned}}, "port"},
		{"port big", []Listener{{Service: "web", Address: "192.0.2.10:70000", TLS: TLSSelfSigned}}, "port"},
		{"wildcard", []Listener{{Service: "web", Address: "0.0.0.0:443", TLS: TLSSelfSigned}}, "allow_any"},
		{"empty host", []Listener{{Service: "web", Address: ":443", TLS: TLSSelfSigned}}, "allow_any"},
		{"bad host", []Listener{{Service: "web", Address: "bad host:443", TLS: TLSSelfSigned}}, "invalid host"},
		{"plain public", []Listener{{Service: "web", Address: "192.0.2.10:80", TLS: TLSPlain}}, "loopback"},
		{"tls", []Listener{{Service: "web", Address: "192.0.2.10:443", TLS: "file"}}, "tls"},
		{"dup", []Listener{ok, {Service: "api", Address: "192.0.2.10:443", TLS: TLSSelfSigned}}, "duplicate"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ls := c.ls
			if c.name == "too many" {
				for i := range ls {
					ls[i] = ok
				}
			}
			err := ValidateListeners(ls)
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

func TestValidHost(t *testing.T) {
	for h, want := range map[string]bool{
		"192.0.2.1": true, "2001:db8::1": true, "csd.example.test": true, "csd.example.test.": true, "a": true,
		"": false, "-a.test": false, "a-.test": false, "a..b": false, "a_b": false, strings.Repeat("a", 64): false,
		strings.Repeat("a.", 130): false,
	} {
		if got := validHost(h); got != want {
			t.Errorf("validHost(%q) = %v", h, got)
		}
	}
}

func TestAffectsLocal(t *testing.T) {
	tcp := func(s string) net.Addr { a, _ := net.ResolveTCPAddr("tcp", s); return a }
	changed := []Listener{{Service: "web", Address: "192.0.2.20:443", TLS: TLSSelfSigned}, initial[1]}
	if affectsLocal(initial, initial, nil) {
		t.Error("identical sets affect nothing")
	}
	if !affectsLocal(initial, changed, nil) {
		t.Error("unknown local addr must be treated as affected")
	}
	if !affectsLocal(initial, changed, tcp("192.0.2.10:443")) {
		t.Error("changing the serving listener is affecting")
	}
	if affectsLocal(initial, changed, tcp("192.0.2.11:8443")) {
		t.Error("other listener unchanged → not affected")
	}
	if !affectsLocal(initial, changed, badAddr{}) {
		t.Error("unparseable local addr → affected")
	}
}

type badAddr struct{}

func (badAddr) Network() string { return "unix" }
func (badAddr) String() string  { return "/run/x.sock" }

func TestServesLocal(t *testing.T) {
	cases := []struct {
		l     string
		local string
		want  bool
	}{
		{"192.0.2.10:443", "192.0.2.10:443", true},
		{"192.0.2.10:443", "192.0.2.10:444", false},
		{"192.0.2.10:443", "192.0.2.11:443", false},
		{"0.0.0.0:443", "192.0.2.11:443", true},
		{"localhost:443", "127.0.0.1:443", true},
		{"localhost:443", "192.0.2.1:443", false},
		{"csd.example.test:443", "192.0.2.1:443", true},
		{"garbage", "192.0.2.1:443", false},
	}
	for _, c := range cases {
		if got := servesLocal(Listener{Address: c.l}, netip.MustParseAddrPort(c.local)); got != c.want {
			t.Errorf("servesLocal(%s, %s) = %v", c.l, c.local, got)
		}
	}
}

func listenersEnv(t *testing.T, ap *fakeApplier) *env {
	return newEnv(t, func(d *Deps) {
		d.InitialListeners = initial
		if ap != nil {
			d.Listeners = ap
		}
	})
}

func TestGetListenersInitialAndEmpty(t *testing.T) {
	e := listenersEnv(t, nil)
	var out listenersResp
	r := e.do("GET", "/api/v1/settings/listeners", nil, "")
	r.decode(t, &out)
	if r.code != 200 || len(out.Listeners) != 2 || out.Pending != nil || strings.Contains(string(r.body), "pending") {
		t.Fatalf("%d %s", r.code, r.body)
	}
	e2 := newEnv(t, nil)
	if r := e2.do("GET", "/api/v1/settings/listeners", nil, ""); r.code != 200 || strings.TrimSpace(string(r.body)) != `{"listeners":[]}` {
		t.Fatalf("%d %s", r.code, r.body)
	}
}

func TestPutListenersPersistOnly(t *testing.T) {
	e := listenersEnv(t, nil)
	next := []Listener{{Service: "web", Address: "192.0.2.20:443", TLS: TLSSelfSigned}}
	r := e.do("PUT", "/api/v1/settings/listeners", next, "192.0.2.10:443")
	var out struct {
		Listeners       []Listener `json:"listeners"`
		RestartRequired bool       `json:"restart_required"`
	}
	r.decode(t, &out)
	if r.code != 200 || !out.RestartRequired || len(out.Listeners) != 1 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	got, _ := e.h.Listeners(context.Background())
	if len(got) != 1 || got[0].Address != "192.0.2.20:443" {
		t.Fatalf("not persisted: %+v", got)
	}
	if e.clock.lastTimer() != nil {
		t.Fatal("no revert timer without applier")
	}
}

func TestPutListenersInvalid(t *testing.T) {
	e := listenersEnv(t, &fakeApplier{})
	if r := e.do("PUT", "/api/v1/settings/listeners", []Listener{{Service: "web", Address: "0.0.0.0:443", TLS: TLSSelfSigned}}, ""); r.code != 400 {
		t.Fatalf("wildcard: %d", r.code)
	}
	if r := e.do("PUT", "/api/v1/settings/listeners", `[{"service":"web","address":"192.0.2.1:1","tls":"plain","bogus":1}]`, ""); r.code != 400 {
		t.Fatalf("unknown field: %d", r.code)
	}
	if r := e.do("PUT", "/api/v1/settings/listeners", nil, ""); r.code != 400 {
		t.Fatalf("empty body: %d", r.code)
	}
}

func TestPutListenersNotAffectingAppliesImmediately(t *testing.T) {
	ap := &fakeApplier{}
	e := listenersEnv(t, ap)
	next := []Listener{initial[0], {Service: "mcp", Address: "192.0.2.12:8443", TLS: TLSSelfSigned}}
	r := e.do("PUT", "/api/v1/settings/listeners", next, "192.0.2.10:443")
	if r.code != 200 || !strings.Contains(string(r.body), `"restart_required":false`) {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if got := ap.last(); len(got) != 2 || got[1].Address != "192.0.2.12:8443" {
		t.Fatalf("applied %+v", got)
	}
	if e.clock.lastTimer() != nil {
		t.Fatal("unexpected pending change")
	}
}

func TestPutListenersApplyError(t *testing.T) {
	ap := &fakeApplier{err: errors.New("bind: address in use")}
	e := listenersEnv(t, ap)
	r := e.do("PUT", "/api/v1/settings/listeners", []Listener{initial[0]}, "192.0.2.11:8443")
	if r.code != http.StatusServiceUnavailable {
		t.Fatalf("%d %s", r.code, r.body)
	}
	got, _ := e.h.Listeners(context.Background())
	if len(got) != 2 {
		t.Fatal("must not persist a failed apply")
	}
}

func startPending(t *testing.T, e *env) string {
	t.Helper()
	next := []Listener{{Service: "web", Address: "192.0.2.20:443", TLS: TLSSelfSigned}, initial[1]}
	r := e.do("PUT", "/api/v1/settings/listeners", next, "192.0.2.10:443")
	var out struct {
		ChangeID        string `json:"change_id"`
		RequiresConfirm bool   `json:"requires_confirm"`
		RevertAt        string `json:"revert_at"`
	}
	r.decode(t, &out)
	if r.code != http.StatusAccepted || !out.RequiresConfirm || out.ChangeID == "" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if out.RevertAt != "2026-11-28T12:01:00Z" {
		t.Fatalf("revert_at %s", out.RevertAt)
	}
	if tm := e.clock.lastTimer(); tm == nil || tm.d != DefaultRevertAfter {
		t.Fatalf("timer %+v", tm)
	}
	return out.ChangeID
}

func TestListenerAutoRevert(t *testing.T) {
	ap := &fakeApplier{}
	e := listenersEnv(t, ap)
	id := startPending(t, e)

	r := e.do("GET", "/api/v1/settings/listeners/pending", nil, "")
	if r.code != 200 || !strings.Contains(string(r.body), id) || !strings.Contains(string(r.body), "192.0.2.20:443") {
		t.Fatalf("pending: %d %s", r.code, r.body)
	}
	// a second change while pending → 409
	if r := e.do("PUT", "/api/v1/settings/listeners", initial, ""); r.code != http.StatusConflict {
		t.Fatalf("second change: %d", r.code)
	}
	// timer fires: previous set re-applied and re-persisted
	e.clock.lastTimer().f()
	if got := ap.last(); len(got) != 2 || got[0].Address != "192.0.2.10:443" {
		t.Fatalf("reverted apply %+v", got)
	}
	got, _ := e.h.Listeners(context.Background())
	if got[0].Address != "192.0.2.10:443" {
		t.Fatalf("reverted persist %+v", got)
	}
	if r := e.do("GET", "/api/v1/settings/listeners/pending", nil, ""); !strings.Contains(string(r.body), `"pending":null`) {
		t.Fatalf("pending after revert: %s", r.body)
	}
	// confirming after revert is too late
	if r := e.do("POST", "/api/v1/settings/listeners/confirm", map[string]string{"change_id": id}, "192.0.2.20:443"); r.code != 404 {
		t.Fatalf("late confirm: %d", r.code)
	}
	// stale timer firing again is a no-op
	n := len(ap.calls)
	e.clock.lastTimer().f()
	if len(ap.calls) != n {
		t.Fatal("stale revert ran")
	}
}

func TestListenerConfirmPreventsRevert(t *testing.T) {
	ap := &fakeApplier{}
	e := listenersEnv(t, ap)
	id := startPending(t, e)
	if r := e.do("POST", "/api/v1/settings/listeners/confirm", map[string]string{"change_id": "nope"}, ""); r.code != 404 {
		t.Fatalf("wrong id: %d", r.code)
	}
	if r := e.do("POST", "/api/v1/settings/listeners/confirm", `{"change_id":"x","y":1}`, ""); r.code != 400 {
		t.Fatalf("bad body: %d", r.code)
	}
	// confirm over the old address (or an unknown one) is refused; timer stays armed
	for _, local := range []string{"192.0.2.10:443", ""} {
		if r := e.do("POST", "/api/v1/settings/listeners/confirm", map[string]string{"change_id": id}, local); r.code != 409 {
			t.Fatalf("confirm via %q: %d", local, r.code)
		}
	}
	if e.clock.lastTimer().stopped || e.h.pending == nil {
		t.Fatal("refused confirm must keep the change pending")
	}
	r := e.do("POST", "/api/v1/settings/listeners/confirm", map[string]string{"change_id": id}, "192.0.2.20:443")
	if r.code != 200 || !strings.Contains(string(r.body), `"confirmed":true`) {
		t.Fatalf("%d %s", r.code, r.body)
	}
	tm := e.clock.lastTimer()
	if !tm.stopped {
		t.Fatal("timer not stopped")
	}
	n := len(ap.calls)
	tm.f() // even if it raced, it must not revert
	if len(ap.calls) != n {
		t.Fatal("confirmed change reverted")
	}
	got, _ := e.h.Listeners(context.Background())
	if got[0].Address != "192.0.2.20:443" {
		t.Fatalf("persisted %+v", got)
	}
}

func TestRevertAfterInjectedAndClose(t *testing.T) {
	ap := &fakeApplier{}
	e := newEnv(t, func(d *Deps) { d.InitialListeners = initial; d.Listeners = ap; d.RevertAfter = 5e9 })
	r := e.do("PUT", "/api/v1/settings/listeners", []Listener{initial[1]}, "")
	if r.code != http.StatusAccepted || e.clock.lastTimer().d != 5e9 {
		t.Fatalf("%d", r.code)
	}
	e.h.Close()
	if !e.clock.lastTimer().stopped {
		t.Fatal("close must stop timer")
	}
	got, _ := e.h.Listeners(context.Background())
	if len(got) != 2 {
		t.Fatalf("close must restore the previous set: %+v", got)
	}
	e.h.Close() // idempotent
}

func TestCloseRestoreFailureIsLogged(t *testing.T) {
	e := listenersEnv(t, &fakeApplier{})
	startPending(t, e)
	_ = e.db.Close()
	e.h.Close()
	if e.h.pending != nil {
		t.Fatal("pending not cleared")
	}
}

func TestArrivedOn(t *testing.T) {
	req := httptest.NewRequest("POST", "/", nil)
	if arrivedOn(initial, req) {
		t.Fatal("unknown local addr")
	}
	req = req.WithContext(context.WithValue(req.Context(), http.LocalAddrContextKey, badAddr{}))
	if arrivedOn(initial, req) {
		t.Fatal("unparseable local addr")
	}
}

func TestListenersDBErrors(t *testing.T) {
	ap := &fakeApplier{}
	e := listenersEnv(t, ap)
	_ = e.db.Close()
	if r := e.do("GET", "/api/v1/settings/listeners", nil, ""); r.code != 500 {
		t.Fatalf("get: %d", r.code)
	}
	if r := e.do("PUT", "/api/v1/settings/listeners", initial, ""); r.code != 500 {
		t.Fatalf("put: %d", r.code)
	}
	e2 := listenersEnv(t, nil)
	_ = e2.db.Close()
	if r := e2.do("PUT", "/api/v1/settings/listeners", initial, ""); r.code != 500 {
		t.Fatalf("put persist-only: %d", r.code)
	}
}

// failingSetApplier closes the DB on apply so the following persist fails.
type closingApplier struct {
	fakeApplier
	e *env
}

func (c *closingApplier) ApplyListeners(ctx context.Context, ls []Listener) error {
	_ = c.fakeApplier.ApplyListeners(ctx, ls)
	if len(c.calls) == 1 {
		_ = c.e.db.Close()
	}
	return nil
}

func TestListenersPersistFailureReapplies(t *testing.T) {
	ca := &closingApplier{}
	e := newEnv(t, func(d *Deps) { d.InitialListeners = initial; d.Listeners = ca })
	ca.e = e
	r := e.do("PUT", "/api/v1/settings/listeners", []Listener{initial[0]}, "")
	if r.code != 500 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if got := ca.last(); len(got) != 2 {
		t.Fatalf("previous not re-applied: %+v", got)
	}
}

func TestRevertLogsFailures(t *testing.T) {
	ap := &fakeApplier{}
	e := listenersEnv(t, ap)
	startPending(t, e)
	ap.err = errors.New("fail")
	_ = e.db.Close()
	e.clock.lastTimer().f() // must not panic; errors are logged
	if e.h.pending != nil {
		t.Fatal("pending not cleared")
	}
}
