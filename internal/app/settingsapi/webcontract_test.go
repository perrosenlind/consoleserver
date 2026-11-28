package settingsapi

// Tests for the request/response shapes used by web/src/features/settings.

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

type putResp struct {
	Listeners []Listener   `json:"listeners"`
	Pending   *pendingView `json:"pending"`
	ChangeID  string       `json:"change_id"`
}

var changedSet = []Listener{{Service: "web", Address: "192.0.2.20:443", TLS: TLSSelfSigned}, initial[1]}

func TestPutListenersObjectFormWithConfirmWithin(t *testing.T) {
	ap := &fakeApplier{}
	e := listenersEnv(t, ap)
	r := e.do("PUT", "/api/v1/settings/listeners", map[string]any{"listeners": changedSet, "confirm_within": "120s"}, "192.0.2.10:443")
	var out putResp
	r.decode(t, &out)
	if r.code != http.StatusAccepted || out.Pending == nil || out.Pending.ID == "" || out.Pending.ID != out.ChangeID || len(out.Listeners) != 2 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if !out.Pending.RevertAt.Equal(fixedNow.Add(120 * time.Second)) {
		t.Fatalf("revert_at %v", out.Pending.RevertAt)
	}
	if tm := e.clock.lastTimer(); tm == nil || tm.d != 120*time.Second {
		t.Fatalf("timer %+v", tm)
	}
	// GET reports the pending change for the banner.
	var g listenersResp
	r = e.do("GET", "/api/v1/settings/listeners", nil, "")
	r.decode(t, &g)
	if g.Pending == nil || g.Pending.ID != out.Pending.ID || !g.Pending.RevertAt.Equal(out.Pending.RevertAt) {
		t.Fatalf("GET pending: %s", r.body)
	}
	// confirm with {id} (new field name) through the new address
	r = e.do("POST", "/api/v1/settings/listeners/confirm", map[string]string{"id": out.Pending.ID}, "192.0.2.20:443")
	if r.code != 200 || e.h.pending != nil {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
}

func TestPutListenersObjectFormNoPending(t *testing.T) {
	ap := &fakeApplier{}
	e := listenersEnv(t, ap)
	next := []Listener{initial[0], {Service: "mcp", Address: "192.0.2.12:8443", TLS: TLSSelfSigned}}
	r := e.do("PUT", "/api/v1/settings/listeners", map[string]any{"listeners": next}, "192.0.2.10:443")
	if r.code != 200 || strings.Contains(string(r.body), "pending") || len(ap.last()) != 2 {
		t.Fatalf("%d %s", r.code, r.body)
	}
}

func TestPutListenersConfirmWithinNumberAndDefault(t *testing.T) {
	for _, c := range []struct {
		within any
		want   time.Duration
	}{{30, 30 * time.Second}, {"", DefaultRevertAfter}, {nil, DefaultRevertAfter}, {"10m", 10 * time.Minute}} {
		e := listenersEnv(t, &fakeApplier{})
		body := map[string]any{"listeners": changedSet, "confirm_within": c.within}
		if r := e.do("PUT", "/api/v1/settings/listeners", body, "192.0.2.10:443"); r.code != http.StatusAccepted {
			t.Fatalf("%v: %d %s", c.within, r.code, r.body)
		}
		if tm := e.clock.lastTimer(); tm == nil || tm.d != c.want {
			t.Fatalf("%v: timer %+v", c.within, tm)
		}
	}
}

func TestPutListenersBadBodies(t *testing.T) {
	e := listenersEnv(t, &fakeApplier{})
	bad := []string{
		`{"listeners":[],"confirm_within":"5s"}`,
		`{"listeners":[],"confirm_within":"11m"}`,
		`{"listeners":[],"confirm_within":"soon"}`,
		`{"listeners":[],"confirm_within":true}`,
		`{"listeners":[],"confirm_within":601}`,
		`{"listeners":[],"confirm_within":-1}`,
		`{"listeners":[],"extra":1}`,
		`[{"service":"web","address":"192.0.2.20:443","tls":"self-signed","x":1}]`,
		`{"listeners":[{"service":"web","address":"192.0.2.20:443","tls":"self-signed","x":1}]}`,
		`"nope"`,
	}
	for _, b := range bad {
		if r := e.do("PUT", "/api/v1/settings/listeners", b, "192.0.2.10:443"); r.code != 400 {
			t.Errorf("%s: %d %s", b, r.code, r.body)
		}
	}
	if e.h.pending != nil {
		t.Fatal("bad body created a pending change")
	}
}

func TestParseConfirmWithin(t *testing.T) {
	cases := []struct {
		in   string
		want time.Duration
		err  bool
	}{
		{``, 0, false}, {`null`, 0, false}, {`""`, 0, false}, {`"10s"`, 10 * time.Second, false},
		{`"9s"`, 0, true}, {`10`, 10 * time.Second, false}, {`9.5`, 0, true}, {`{}`, 0, true},
	}
	for _, c := range cases {
		got, err := parseConfirmWithin(json.RawMessage(c.in))
		if (err != nil) != c.err || got != c.want {
			t.Errorf("%q: %v %v", c.in, got, err)
		}
	}
}

func TestListenerRevertEndpoint(t *testing.T) {
	ap := &fakeApplier{}
	e := listenersEnv(t, ap)
	id := startPending(t, e)
	if r := e.do("POST", "/api/v1/settings/listeners/revert", map[string]string{"id": "nope"}, ""); r.code != 404 {
		t.Fatalf("wrong id: %d", r.code)
	}
	if r := e.do("POST", "/api/v1/settings/listeners/revert", map[string]string{"id": id, "change_id": "other"}, ""); r.code != 400 {
		t.Fatalf("conflicting ids: %d", r.code)
	}
	if r := e.do("POST", "/api/v1/settings/listeners/revert", `{"id":1}`, ""); r.code != 400 {
		t.Fatalf("bad body: %d", r.code)
	}
	// revert may arrive on the old address
	r := e.do("POST", "/api/v1/settings/listeners/revert", map[string]string{"id": id}, "192.0.2.10:443")
	if r.code != 200 || !strings.Contains(string(r.body), `"reverted":true`) {
		t.Fatalf("%d %s", r.code, r.body)
	}
	if got := ap.last(); len(got) != 2 || got[0].Address != "192.0.2.10:443" {
		t.Fatalf("reverted apply %+v", got)
	}
	if got, _ := e.h.Listeners(context.Background()); got[0].Address != "192.0.2.10:443" {
		t.Fatalf("reverted persist %+v", got)
	}
	tm := e.clock.lastTimer()
	if !tm.stopped || e.h.pending != nil {
		t.Fatal("timer must be stopped and pending cleared")
	}
	n := len(ap.calls)
	tm.f()
	if len(ap.calls) != n {
		t.Fatal("stale timer re-reverted")
	}
	// legacy change_id alias on revert is accepted (now 404: nothing pending)
	if r := e.do("POST", "/api/v1/settings/listeners/revert", map[string]string{"change_id": id}, ""); r.code != 404 {
		t.Fatalf("after revert: %d", r.code)
	}
	// a new change can start afterwards
	if r := e.do("PUT", "/api/v1/settings/listeners", changedSet, "192.0.2.10:443"); r.code != http.StatusAccepted {
		t.Fatalf("new change: %d %s", r.code, r.body)
	}
}

func TestProfilesSecretIDFields(t *testing.T) {
	e := newEnv(t, nil)
	base := "/api/v1/profiles/ssh"
	body := map[string]any{"name": "fw1", "host": "192.0.2.40", "port": 22, "username": "admin",
		"password_secret_id": "vault:sec-pw", "private_key_secret_id": "sec-key", "key_passphrase_secret_id": " vault:sec-pp"}
	r := e.do("POST", base, body, "")
	var raw map[string]any
	r.decode(t, &raw)
	if r.code != 201 || raw["password_secret_id"] != "sec-pw" || raw["password_ref"] != "sec-pw" ||
		raw["private_key_secret_id"] != "sec-key" || raw["key_ref"] != "sec-key" || raw["key_passphrase_secret_id"] != "sec-pp" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	id := raw["id"].(string)
	// stored bodies keep the legacy *_ref keys and bare ids
	d, err := e.h.repo["ssh"].Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	var b map[string]any
	if err := d.Decode(&b); err != nil || b["password_ref"] != "sec-pw" || b["key_passphrase_ref"] != "sec-pp" {
		t.Fatalf("stored %v %v", b, err)
	}
	// PUT with legacy names + vault prefix
	put := map[string]any{"name": "fw1", "host": "192.0.2.40", "username": "admin", "password_ref": "vault:sec-pw2"}
	r = e.do("PUT", base+"/"+id, put, "")
	var p Profile
	r.decode(t, &p)
	if r.code != 200 || p.PasswordRef != "sec-pw2" || p.KeyRef != "" || p.KeyPassphraseRef != "" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	// PATCH new name
	r = e.do("PATCH", base+"/"+id, map[string]any{"private_key_secret_id": "sec-k3", "key_passphrase_secret_id": "sec-p3"}, "")
	r.decode(t, &p)
	if r.code != 200 || p.KeyRef != "sec-k3" || p.KeyPassphraseRef != "sec-p3" || p.PasswordRef != "sec-pw2" {
		t.Fatalf("%d %s", r.code, r.body)
	}
	// both names with different values
	conflict := map[string]any{"name": "fw2", "host": "192.0.2.41", "password_secret_id": "a", "password_ref": "b"}
	if r := e.do("POST", base, conflict, ""); r.code != 400 || !strings.Contains(string(r.body), "password_secret_id") {
		t.Fatalf("conflict: %d %s", r.code, r.body)
	}
	conflict = map[string]any{"name": "fw2", "host": "192.0.2.41", "private_key_secret_id": "a", "key_ref": "b"}
	if r := e.do("POST", base, conflict, ""); r.code != 400 {
		t.Fatalf("key conflict: %d %s", r.code, r.body)
	}
	// same value under both names (one prefixed) is fine
	same := map[string]any{"name": "fw3", "host": "192.0.2.42", "password_secret_id": "vault:x", "password_ref": "x"}
	if r := e.do("POST", base, same, ""); r.code != 201 {
		t.Fatalf("same: %d %s", r.code, r.body)
	}
}

func TestTelnetProfilesSecretIDFields(t *testing.T) {
	e := newEnv(t, nil)
	base := "/api/v1/profiles/telnet"
	r := e.do("POST", base, map[string]any{"name": "t1", "host": "192.0.2.31", "password_secret_id": "vault:sec-t"}, "")
	var p Profile
	r.decode(t, &p)
	if r.code != 201 || p.PasswordRef != "sec-t" || strings.Contains(string(r.body), "key_") {
		t.Fatalf("%d %s", r.code, r.body)
	}
	for _, k := range []string{"private_key_secret_id", "key_passphrase_secret_id"} {
		if r := e.do("POST", base, map[string]any{"name": "t2", "host": "192.0.2.32", k: "x"}, ""); r.code != 400 {
			t.Fatalf("%s accepted: %d", k, r.code)
		}
	}
}

func TestStripVaultPrefix(t *testing.T) {
	for in, want := range map[string]string{"": "", "abc": "abc", "vault:abc": "abc", " vault: abc ": "abc", "secret:x": "secret:x"} {
		if got := StripVaultPrefix(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestTLSUploadFlattenedCertInfo(t *testing.T) {
	e, _ := tlsEnv(t, &fakeSecrets{})
	c, k := makePair(t, fixedNow.Add(24*time.Hour))
	r := e.upload(part{"cert", c}, part{"key", k})
	var out struct {
		Subject     string    `json:"subject"`
		Issuer      string    `json:"issuer"`
		SANs        []string  `json:"sans"`
		NotBefore   time.Time `json:"not_before"`
		NotAfter    time.Time `json:"not_after"`
		Fingerprint string    `json:"fingerprint"`
		KeySecretID string    `json:"key_secret_id"`
	}
	r.decode(t, &out)
	if r.code != 200 || out.Subject != "CN=csd.example.test" || out.Issuer == "" || len(out.SANs) != 2 ||
		out.NotBefore.IsZero() || !out.NotAfter.After(out.NotBefore) || len(out.Fingerprint) != 64 || out.KeySecretID != "sec-01" {
		t.Fatalf("%d %s", r.code, r.body)
	}
}
