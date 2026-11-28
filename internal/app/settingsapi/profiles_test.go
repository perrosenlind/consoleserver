package settingsapi

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func sshBody(name string) map[string]any {
	return map[string]any{"name": name, "host": "192.0.2.30", "port": 22, "username": "admin",
		"password_ref": "sec-pw", "key_ref": "sec-key", "bind_interface": "eth0", "device_id": "dev1"}
}

func TestProfileNormalize(t *testing.T) {
	ok := Profile{Name: " r1 ", Host: "router.example.test"}
	cases := []struct {
		name string
		mod  func(*Profile)
		want string
	}{
		{"ok", func(*Profile) {}, ""},
		{"v6", func(p *Profile) { p.Host = "[2001:db8::5]" }, ""},
		{"no name", func(p *Profile) { p.Name = " " }, "name"},
		{"long name", func(p *Profile) { p.Name = strings.Repeat("n", 129) }, "name"},
		{"ctrl name", func(p *Profile) { p.Name = "a\nb" }, "name"},
		{"no host", func(p *Profile) { p.Host = "" }, "host"},
		{"scheme", func(p *Profile) { p.Host = "ssh://192.0.2.1" }, "scheme"},
		{"host port", func(p *Profile) { p.Host = "192.0.2.1:22" }, "host"},
		{"host path", func(p *Profile) { p.Host = "a/b" }, "host"},
		{"port", func(p *Profile) { p.Port = 70000 }, "port"},
		{"neg port", func(p *Profile) { p.Port = -1 }, "port"},
		{"user", func(p *Profile) { p.Username = strings.Repeat("u", 129) }, "username"},
		{"pw ref", func(p *Profile) { p.PasswordRef = "has space" }, "password_secret_id"},
		{"key ref", func(p *Profile) { p.KeyRef = strings.Repeat("k", 129) }, "private_key_secret_id"},
		{"pass ref", func(p *Profile) { p.KeyRef, p.KeyPassphraseRef = "k", "a b" }, "key_passphrase_secret_id"},
		{"pass no key", func(p *Profile) { p.KeyPassphraseRef = "pp" }, "needs private_key_secret_id"},
		{"ifname", func(p *Profile) { p.BindInterface = "eth0;rm" }, "bind_interface"},
		{"ifname long", func(p *Profile) { p.BindInterface = strings.Repeat("e", 16) }, "bind_interface"},
		{"device", func(p *Profile) { p.DeviceID = "a b" }, "device_id"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := ok
			c.mod(&p)
			err := kindSSH.normalize(&p)
			if c.want == "" {
				if err != nil || p.Name != "r1" || p.Port != 22 {
					t.Fatalf("%v %+v", err, p)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v want %q", err, c.want)
			}
		})
	}
	p := Profile{Name: "t", Host: "192.0.2.1"}
	if err := kindTelnet.normalize(&p); err != nil || p.Port != 23 {
		t.Fatalf("telnet default port: %v %d", err, p.Port)
	}
}

func TestSSHProfileCRUD(t *testing.T) {
	e := newEnv(t, nil)
	base := "/api/v1/profiles/ssh"
	r := e.do("POST", base, sshBody("r1"), "")
	if r.code != 201 {
		t.Fatalf("create: %d %s", r.code, r.body)
	}
	var p Profile
	r.decode(t, &p)
	if p.ID == "" || p.KeyRef != "sec-key" || p.PasswordRef != "sec-pw" || p.CreatedAt.IsZero() {
		t.Fatalf("%+v", p)
	}
	if r := e.do("POST", base, sshBody("r1"), ""); r.code != 409 {
		t.Fatalf("dup create: %d", r.code)
	}
	r = e.do("POST", base, sshBody("r2"), "")
	var p2 Profile
	r.decode(t, &p2)

	var got Profile
	r = e.do("GET", base+"/"+p.ID, nil, "")
	r.decode(t, &got)
	if r.code != 200 || got.Name != "r1" || got.Host != "192.0.2.30" {
		t.Fatalf("get: %d %s", r.code, r.body)
	}
	if r := e.do("GET", base+"/nope", nil, ""); r.code != 404 {
		t.Fatalf("get missing: %d", r.code)
	}

	// list with paging
	var page contracts.Page[Profile]
	r = e.do("GET", base+"?limit=1", nil, "")
	r.decode(t, &page)
	if r.code != 200 || len(page.Items) != 1 || page.NextCursor == "" {
		t.Fatalf("page1: %s", r.body)
	}
	r = e.do("GET", base+"?limit=1&cursor="+page.NextCursor, nil, "")
	var page2 contracts.Page[Profile]
	r.decode(t, &page2)
	if len(page2.Items) != 1 || page2.Items[0].ID == page.Items[0].ID {
		t.Fatalf("page2: %s", r.body)
	}
	if r := e.do("GET", base+"?limit=0", nil, ""); r.code != 400 {
		t.Fatalf("bad limit: %d", r.code)
	}

	// PUT full replace
	upd := sshBody("r1-renamed")
	upd["port"] = 2222
	delete(upd, "key_ref")
	r = e.do("PUT", base+"/"+p.ID, upd, "")
	got = Profile{}
	r.decode(t, &got)
	if r.code != 200 || got.Name != "r1-renamed" || got.Port != 2222 || got.KeyRef != "" {
		t.Fatalf("put: %d %s", r.code, r.body)
	}
	if r := e.do("PUT", base+"/"+p.ID, sshBody("r2"), ""); r.code != 409 {
		t.Fatalf("put dup: %d", r.code)
	}
	if r := e.do("PUT", base+"/nope", sshBody("r9"), ""); r.code != 404 {
		t.Fatalf("put missing: %d", r.code)
	}
	bad := sshBody("r1-renamed")
	bad["host"] = "https://x"
	if r := e.do("PUT", base+"/"+p.ID, bad, ""); r.code != 400 {
		t.Fatalf("put invalid: %d", r.code)
	}

	// PATCH merge
	req := httptest.NewRequest("PATCH", base+"/"+p.ID, strings.NewReader(`{"username":"ops","key_ref":"sec-key2"}`))
	req.Header.Set("Content-Type", "application/merge-patch+json")
	r = e.serve(req)
	r.decode(t, &got)
	if r.code != 200 || got.Username != "ops" || got.KeyRef != "sec-key2" || got.Name != "r1-renamed" || got.Port != 2222 {
		t.Fatalf("patch: %d %s", r.code, r.body)
	}
	if r := e.do("PATCH", base+"/"+p.ID, map[string]any{"name": "r2"}, ""); r.code != 409 {
		t.Fatalf("patch dup: %d", r.code)
	}
	if r := e.do("PATCH", base+"/"+p.ID, map[string]any{"port": 0, "name": "x", "host": "h.example.test", "password_ref": "p", "bind_interface": "", "device_id": ""}, ""); r.code != 200 {
		t.Fatalf("patch all: %d %s", r.code, r.body)
	}
	if r := e.do("PATCH", base+"/nope", map[string]any{"name": "z"}, ""); r.code != 404 {
		t.Fatalf("patch missing: %d", r.code)
	}

	// DELETE
	if r := e.do("DELETE", base+"/"+p.ID, nil, ""); r.code != 204 {
		t.Fatalf("delete: %d", r.code)
	}
	if r := e.do("DELETE", base+"/"+p.ID, nil, ""); r.code != 404 {
		t.Fatalf("delete again: %d", r.code)
	}
}

func TestProfilesRejectSecretLiterals(t *testing.T) {
	e := newEnv(t, nil)
	r := e.do("POST", "/api/v1/profiles/ssh", sshBody("r1"), "")
	var p Profile
	r.decode(t, &p)
	for _, field := range []string{"password", "key", "private_key", "passphrase"} {
		b := sshBody("s-" + field)
		b[field] = "hunter2"
		r := e.do("POST", "/api/v1/profiles/ssh", b, "")
		if r.code != 400 || strings.Contains(string(r.body), "hunter2") {
			t.Errorf("ssh POST %s: %d %s", field, r.code, r.body)
		}
		if r := e.do("PUT", "/api/v1/profiles/ssh/"+p.ID, b, ""); r.code != 400 {
			t.Errorf("ssh PUT %s: %d", field, r.code)
		}
		if r := e.do("PATCH", "/api/v1/profiles/ssh/"+p.ID, map[string]any{field: "hunter2"}, ""); r.code != 400 {
			t.Errorf("ssh PATCH %s: %d", field, r.code)
		}
		tb := map[string]any{"name": "t-" + field, "host": "192.0.2.31", field: "hunter2"}
		if r := e.do("POST", "/api/v1/profiles/telnet", tb, ""); r.code != 400 {
			t.Errorf("telnet POST %s: %d", field, r.code)
		}
	}
}

func TestTelnetProfileCRUD(t *testing.T) {
	e := newEnv(t, nil)
	base := "/api/v1/profiles/telnet"
	// telnet has no key_ref
	if r := e.do("POST", base, map[string]any{"name": "t1", "host": "192.0.2.31", "key_ref": "k"}, ""); r.code != 400 {
		t.Fatalf("key_ref accepted: %d", r.code)
	}
	r := e.do("POST", base, map[string]any{"name": "t1", "host": "192.0.2.31", "password_ref": "sec-pw"}, "")
	var p Profile
	r.decode(t, &p)
	if r.code != 201 || p.Port != 23 || strings.Contains(string(r.body), "key_ref") {
		t.Fatalf("create: %d %s", r.code, r.body)
	}
	if r := e.do("POST", base, map[string]any{"name": "t2", "host": "192.0.2.31", "port": 99999}, ""); r.code != 400 {
		t.Fatalf("bad port: %d", r.code)
	}
	if r := e.do("PATCH", base+"/"+p.ID, map[string]any{"key_ref": "k"}, ""); r.code != 400 {
		t.Fatalf("patch key_ref: %d", r.code)
	}
	r = e.do("PATCH", base+"/"+p.ID, map[string]any{"port": 2323}, "")
	if r.code != 200 || !strings.Contains(string(r.body), `"port":2323`) {
		t.Fatalf("patch: %d %s", r.code, r.body)
	}
	if r := e.do("PUT", base+"/"+p.ID, map[string]any{"name": "t1", "host": "192.0.2.32"}, ""); r.code != 200 {
		t.Fatalf("put: %d", r.code)
	}
	if r := e.do("PUT", base+"/"+p.ID, `{"name":`, ""); r.code != 400 {
		t.Fatalf("put garbage: %d", r.code)
	}
	r = e.do("GET", base, nil, "")
	if r.code != 200 || !strings.Contains(string(r.body), "192.0.2.32") {
		t.Fatalf("list: %s", r.body)
	}
	// ssh and telnet names are independent namespaces
	if r := e.do("POST", "/api/v1/profiles/ssh", sshBody("t1"), ""); r.code != 201 {
		t.Fatalf("cross-kind name: %d", r.code)
	}
	if r := e.do("POST", base, "", ""); r.code != 400 {
		t.Fatalf("empty: %d", r.code)
	}
}

func TestProfilesDBErrors(t *testing.T) {
	e := newEnv(t, nil)
	base := "/api/v1/profiles/ssh"
	r := e.do("POST", base, sshBody("r1"), "")
	var p Profile
	r.decode(t, &p)
	// corrupt body → decode failure on read paths
	if _, err := e.db.Exec("UPDATE ssh_profiles SET body = '[1]' WHERE id = ?", p.ID); err != nil {
		t.Fatal(err)
	}
	if r := e.do("GET", base+"/"+p.ID, nil, ""); r.code != 500 {
		t.Fatalf("corrupt get: %d", r.code)
	}
	if r := e.do("GET", base, nil, ""); r.code != 500 {
		t.Fatalf("corrupt list: %d", r.code)
	}
	_ = e.db.Close()
	for _, c := range []struct{ m, p string }{{"GET", base}, {"POST", base}, {"GET", base + "/x"},
		{"PUT", base + "/x"}, {"PATCH", base + "/x"}, {"DELETE", base + "/x"}} {
		var body any
		if c.m != "GET" && c.m != "DELETE" {
			body = sshBody("z")
		}
		if r := e.do(c.m, c.p, body, ""); r.code != 500 {
			t.Errorf("%s %s: %d", c.m, c.p, r.code)
		}
	}
}
