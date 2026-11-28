package adminapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/secrets"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func (e *env) createSecret(name, value string) string {
	e.t.Helper()
	m := e.expect(e.do("POST", "/api/v1/secrets", map[string]any{"name": name, "kind": "password", "value": value}), http.StatusCreated, "")
	return m["id"].(string)
}

func TestSecretsCRUD(t *testing.T) {
	e := newEnv(t)
	id := e.createSecret("router-admin", "pw-one")
	m := e.expect(e.do("GET", "/api/v1/secrets/"+id, nil), http.StatusOK, "")
	if m["name"] != "router-admin" || m["kind"] != "password" || m["fingerprint"] == "" {
		t.Fatalf("meta %v", m)
	}
	// base64 create, default kind generic
	m = e.expect(e.do("POST", "/api/v1/secrets", map[string]any{"name": "tok", "value_b64": base64.StdEncoding.EncodeToString([]byte("abc")), "description": "d"}), http.StatusCreated, "")
	if m["kind"] != "generic" {
		t.Fatalf("kind %v", m["kind"])
	}
	// replace keeps name/kind
	fp := m["fingerprint"]
	m = e.expect(e.do("PUT", "/api/v1/secrets/"+m["id"].(string), map[string]any{"value": "abd"}), http.StatusOK, "")
	if m["name"] != "tok" || m["fingerprint"] == fp {
		t.Fatalf("replace %v", m)
	}
	// list, filters, paging
	p := e.expect(e.do("GET", "/api/v1/secrets?limit=1", nil), http.StatusOK, "")
	if len(p["items"].([]any)) != 1 || p["next_cursor"] == nil {
		t.Fatalf("page %v", p)
	}
	p = e.expect(e.do("GET", "/api/v1/secrets?cursor="+p["next_cursor"].(string), nil), http.StatusOK, "")
	if len(p["items"].([]any)) != 1 {
		t.Fatalf("page2 %v", p)
	}
	p = e.expect(e.do("GET", "/api/v1/secrets?kind=password", nil), http.StatusOK, "")
	if len(p["items"].([]any)) != 1 {
		t.Fatalf("kind filter %v", p)
	}
	p = e.expect(e.do("GET", "/api/v1/secrets?q=ROUTER", nil), http.StatusOK, "")
	if len(p["items"].([]any)) != 1 {
		t.Fatalf("q filter %v", p)
	}
	e.expect(e.do("GET", "/api/v1/secrets?bogus=1", nil), http.StatusBadRequest, contracts.ErrInvalid)
	e.expect(e.do("GET", "/api/v1/secrets?limit=0", nil), http.StatusBadRequest, contracts.ErrInvalid)

	// delete: referenced → 409 unless force
	e.refs[id] = []string{"connection_profile:p1"}
	d := errDetails(e.expect(e.do("DELETE", "/api/v1/secrets/"+id, nil), http.StatusConflict, contracts.ErrConflict))
	if d["reason"] != "referenced" {
		t.Fatalf("details %v", d)
	}
	e.expect(e.do("DELETE", "/api/v1/secrets/"+id+"?force=maybe", nil), http.StatusBadRequest, contracts.ErrInvalid)
	e.expect(e.do("DELETE", "/api/v1/secrets/"+id+"?x=1", nil), http.StatusBadRequest, contracts.ErrInvalid)
	e.refs[id] = []string{"ERR"}
	e.expect(e.do("DELETE", "/api/v1/secrets/"+id, nil), http.StatusInternalServerError, contracts.ErrInternal)
	e.expect(e.do("DELETE", "/api/v1/secrets/"+id+"?force=true", nil), http.StatusNoContent, "")
	e.expect(e.do("GET", "/api/v1/secrets/"+id, nil), http.StatusNotFound, contracts.ErrNotFound)
	e.expect(e.do("DELETE", "/api/v1/secrets/"+id, nil), http.StatusNotFound, contracts.ErrNotFound)
	e.expect(e.do("PUT", "/api/v1/secrets/"+id, map[string]any{"value": "x"}), http.StatusNotFound, contracts.ErrNotFound)
}

func TestSecretsPagingMixedCase(t *testing.T) {
	e := newEnv(t)
	for _, n := range []string{"B", "a", "C", "b"} {
		e.createSecret(n, "v")
	}
	var names []string
	cursor := ""
	for range 10 {
		path := "/api/v1/secrets?limit=1"
		if cursor != "" {
			path += "&cursor=" + cursor
		}
		p := e.expect(e.do("GET", path, nil), 200, "")
		for _, it := range p["items"].([]any) {
			names = append(names, it.(map[string]any)["name"].(string))
		}
		c, _ := p["next_cursor"].(string)
		if c == "" {
			break
		}
		cursor = c
	}
	if strings.Join(names, ",") != "B,C,a,b" {
		t.Fatalf("paged %v", names)
	}
}

func TestSecretsErrors(t *testing.T) {
	e := newEnv(t)
	id := e.createSecret("a", "v")
	cases := []struct {
		name, method, path string
		body               any
		status             int
		code               contracts.ErrorCode
	}{
		{"bad id get", "GET", "/api/v1/secrets/..%2f..%2fetc", nil, 404, contracts.ErrNotFound},
		{"bad id put", "PUT", "/api/v1/secrets/nope", map[string]any{"value": "x"}, 404, contracts.ErrNotFound},
		{"bad id delete", "DELETE", "/api/v1/secrets/nope", nil, 404, contracts.ErrNotFound},
		{"no value", "POST", "/api/v1/secrets", map[string]any{"name": "b"}, 400, contracts.ErrInvalid},
		{"put no value", "PUT", "/api/v1/secrets/" + id, map[string]any{"name": "b"}, 400, contracts.ErrInvalid},
		{"both values", "POST", "/api/v1/secrets", map[string]any{"name": "b", "value": "x", "value_b64": "eA=="}, 400, contracts.ErrInvalid},
		{"bad b64", "POST", "/api/v1/secrets", map[string]any{"name": "b", "value_b64": "!!"}, 400, contracts.ErrInvalid},
		{"b64 not string", "POST", "/api/v1/secrets", `{"name":"b","value_b64":5}`, 400, contracts.ErrInvalid},
		{"value not string", "POST", "/api/v1/secrets", `{"name":"b","value":5}`, 400, contracts.ErrInvalid},
		{"name not string", "POST", "/api/v1/secrets", `{"name":5,"value":"x"}`, 400, contracts.ErrInvalid},
		{"unknown field", "POST", "/api/v1/secrets", `{"name":"b","value":"x","colour":"red"}`, 400, contracts.ErrInvalid},
		{"unknown odd field", "POST", "/api/v1/secrets", `{"name":"b","value":"x","Weird Key!":1}`, 400, contracts.ErrInvalid},
		{"not object", "POST", "/api/v1/secrets", `[1]`, 400, contracts.ErrInvalid},
		{"malformed", "POST", "/api/v1/secrets", `{"name":`, 400, contracts.ErrInvalid},
		{"empty", "POST", "/api/v1/secrets", ``, 400, contracts.ErrInvalid},
		{"bad kind", "POST", "/api/v1/secrets", map[string]any{"name": "b", "kind": "nope", "value": "x"}, 400, contracts.ErrInvalid},
		{"dup name", "POST", "/api/v1/secrets", map[string]any{"name": "a", "value": "x"}, 409, contracts.ErrConflict},
		{"pass on password", "POST", "/api/v1/secrets", map[string]any{"name": "c", "kind": "password", "value": "x", "passphrase": "p"}, 400, contracts.ErrInvalid},
		{"big body", "POST", "/api/v1/secrets", `{"value":"` + strings.Repeat("a", maxSecretBody) + `"}`, 400, contracts.ErrInvalid},
		{"seal", "POST", "/api/v1/secrets/vault/seal", nil, 503, contracts.ErrUnavailable},
		{"unseal", "POST", "/api/v1/secrets/vault/unseal", `{"passphrase":"x"}`, 503, contracts.ErrUnavailable},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e.t = t
			e.expect(e.do(c.method, c.path, c.body), c.status, c.code)
		})
	}
	e.t = t
	r := httptest.NewRequest("POST", "/api/v1/secrets", strings.NewReader(`{"name":"z","value":"x"}`))
	r.Header.Set("Content-Type", "text/plain")
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	e.expect(w, 400, contracts.ErrInvalid)
}

func TestVaultStatusAndRotate(t *testing.T) {
	e := newEnv(t)
	e.createSecret("a", "v")
	m := e.expect(e.do("GET", "/api/v1/secrets/vault", nil), 200, "")
	if m["count"] != float64(1) || m["sealed"] != false || m["protected"] != false || m["rotate_supported"] != true {
		t.Fatalf("status %v", m)
	}
	e.expect(e.do("POST", "/api/v1/secrets/vault/rotate", nil), http.StatusNoContent, "")
	_ = e.vault.Close()
	d := errDetails(e.expect(e.do("GET", "/api/v1/secrets/vault", nil), 503, contracts.ErrUnavailable))
	if d["component"] != "vault" {
		t.Fatalf("details %v", d)
	}
	e.expect(e.do("POST", "/api/v1/secrets/vault/rotate", nil), 503, contracts.ErrUnavailable)
	e.expect(e.do("GET", "/api/v1/secrets", nil), 503, contracts.ErrUnavailable)
}

// minimalManager implements only secrets.Manager (no status/rotate).
type minimalManager struct{ secrets.Manager }

func TestVaultMinimalManager(t *testing.T) {
	v := openVault(t)
	e := newEnv(t, func(d *Deps) { d.Secrets = minimalManager{v} })
	m := e.expect(e.do("GET", "/api/v1/secrets/vault", nil), 200, "")
	if m["rotate_supported"] != false {
		t.Fatalf("%v", m)
	}
	e.expect(e.do("POST", "/api/v1/secrets/vault/rotate", nil), 503, contracts.ErrUnavailable)
}

func TestLockedMapsToUnavailable(t *testing.T) {
	w := httptest.NewRecorder()
	writeVaultError(w, secrets.ErrLocked)
	if w.Code != 503 || !strings.Contains(w.Body.String(), "vault sealed") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestSecretsNilDeps(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.Secrets = (*secrets.Vault)(nil) })
	for _, rt := range [][2]string{{"GET", "/api/v1/secrets"}, {"POST", "/api/v1/secrets"}, {"GET", "/api/v1/secrets/vault"},
		{"POST", "/api/v1/secrets/vault/rotate"}, {"POST", "/api/v1/secrets/vault/seal"}, {"GET", "/api/v1/secrets/sec_x"},
		{"PUT", "/api/v1/secrets/sec_x"}, {"DELETE", "/api/v1/secrets/sec_x"}} {
		d := errDetails(e.expect(e.do(rt[0], rt[1], nil), 503, contracts.ErrUnavailable))
		if d["component"] != "vault" {
			t.Fatalf("%v: %v", rt, d)
		}
	}
}

func TestMCPRefused(t *testing.T) {
	e := newEnv(t)
	id := e.createSecret("a", "v")
	routes := [][2]string{
		{"GET", "/api/v1/secrets"}, {"POST", "/api/v1/secrets"}, {"GET", "/api/v1/secrets/vault"},
		{"POST", "/api/v1/secrets/vault/rotate"}, {"POST", "/api/v1/secrets/vault/seal"}, {"POST", "/api/v1/secrets/vault/unseal"},
		{"GET", "/api/v1/secrets/" + id}, {"PUT", "/api/v1/secrets/" + id}, {"DELETE", "/api/v1/secrets/" + id},
		{"GET", "/api/v1/backups"}, {"POST", "/api/v1/backups"}, {"POST", "/api/v1/backups/restore"},
		{"GET", "/api/v1/backups/x/download"}, {"DELETE", "/api/v1/backups/x"},
		{"GET", "/api/v1/diagnostics-bundles"}, {"POST", "/api/v1/diagnostics-bundles"},
		{"GET", "/api/v1/diagnostics-bundles/x/download"},
	}
	for _, rt := range routes {
		w := e.do(rt[0], rt[1], `{"value":"x"}`, asSource(contracts.SourceMCP))
		d := errDetails(e.expect(w, 403, contracts.ErrForbidden))
		if d["reason"] != "mcp_forbidden" {
			t.Fatalf("%v: %v", rt, d)
		}
	}
	// The secret is untouched.
	e.expect(e.do("GET", "/api/v1/secrets/"+id, nil, asSource(contracts.SourceWeb)), 200, "")
}

func TestAuthzDenied(t *testing.T) {
	e := newEnv(t, func(d *Deps) {
		d.Authz = authz.Func(func(_ contracts.Principal, action, _ string) error {
			if action == "secrets.list" {
				return contracts.Errf(contracts.ErrForbidden, "denied")
			}
			return nil
		})
	})
	e.expect(e.do("GET", "/api/v1/secrets", nil), 403, contracts.ErrForbidden)
	e.expect(e.do("GET", "/api/v1/secrets/vault", nil), 200, "")
}

func TestUnquoteBytes(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{`"plain"`, "plain", true},
		{`"a\"b\\c\/d\b\f\n\r\t"`, "a\"b\\c/d\b\f\n\r\t", true},
		{`"é中"`, "é中", true},
		{`"😀"`, "😀", true},
		{`"\ud83d"`, "�", true},
		{`"\ud83dx"`, "�x", true},
		{`"\u12"`, "", false},
		{`"\uZZZZ"`, "", false},
		{`"\q"`, "", false},
		{`"a\"`, "", false},
		{"\"a\x01\"", "", false},
		{`"a"b"`, "", false},
		{`abc`, "", false},
		{`"`, "", false},
	}
	for _, c := range cases {
		got, err := unquoteBytes([]byte(c.in))
		if (err == nil) != c.ok || (c.ok && string(got) != c.want) {
			t.Errorf("%s: got %q %v", c.in, got, err)
		}
	}
}

func TestDecodeSecretPassphraseB64(t *testing.T) {
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"value":"v","passphrase_b64":"cHc=","kind":null}`))
	in, e := decodeSecret(r, "value", "passphrase_b64", "kind")
	if e != nil || string(in.Passphrase) != "pw" || !in.hasPass {
		t.Fatalf("%v %v", in, e)
	}
	in.wipe()
	if !bytes.Equal(in.Passphrase, []byte{0, 0}) || in.Value[0] != 0 {
		t.Fatal("not wiped")
	}
	r = httptest.NewRequest("POST", "/", strings.NewReader(`{"passphrase":"a","passphrase_b64":"cHc="}`))
	if _, e := decodeSecret(r, "passphrase", "passphrase_b64"); e == nil {
		t.Fatal("want error")
	}
	r = httptest.NewRequest("POST", "/", errReader{})
	if _, e := decodeSecret(r); e == nil {
		t.Fatal("want read error")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, context.Canceled }

func TestLookup(t *testing.T) {
	v := openVault(t)
	md, err := v.Put(context.Background(), secrets.PutRequest{Name: "x", Kind: secrets.KindGeneric, Value: []byte("1")}, contracts.Principal{})
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{md.ID, "x", "name:x"} {
		got, err := lookup(context.Background(), v, ref)
		if err != nil || got.ID != md.ID {
			t.Fatalf("%s: %v %v", ref, got, err)
		}
	}
	if _, err := lookup(context.Background(), v, "sec_"+strings.Repeat("0", 32)); !secrets.IsCode(err, contracts.ErrNotFound) {
		t.Fatal(err)
	}
	_ = v.Close()
	if _, err := lookup(context.Background(), v, md.ID); err == nil {
		t.Fatal("want closed")
	}
	if _, err := lookup(context.Background(), v, "x"); err == nil {
		t.Fatal("want closed")
	}
}
