package plugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type apiClient struct {
	t   *testing.T
	srv *httptest.Server
}

func (c apiClient) do(method, path, ct string, body []byte) (int, map[string]any) {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.srv.URL+path, bytes.NewReader(body))
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return resp.StatusCode, out
}

func errCode(out map[string]any) string {
	e, _ := out["error"].(map[string]any)
	s, _ := e["code"].(string)
	return s
}

func TestAPI(t *testing.T) {
	fg := &fakeGit{}
	env := newMgr(t, func(c *Config) { c.Git = fg })
	mux := http.NewServeMux()
	env.m.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := apiClient{t, srv}
	pkg := pkgSpec{id: "api.one", caps: "{serial.read: true}", wasm: initModule(false, "1")}.tgz(t)

	// inspect (raw body)
	st, out := c.do("POST", "/api/v1/plugins/inspect", "application/gzip", pkg)
	if st != 200 || out["permissions"].(map[string]any)["max_risk"] != "medium" {
		t.Fatal(st, out)
	}
	// install via multipart
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	mw.WriteField("note", "ignored")
	fw, _ := mw.CreateFormFile("file", "p.tgz")
	fw.Write(pkg)
	mw.Close()
	st, out = c.do("POST", "/api/v1/plugins", mw.FormDataContentType(), mp.Bytes())
	if st != 201 || out["status"] != "pending_approval" {
		t.Fatal(st, out)
	}
	// duplicate -> 409
	st, out = c.do("POST", "/api/v1/plugins", "application/gzip", pkg)
	if st != 409 || errCode(out) != "conflict" {
		t.Fatal(st, out)
	}
	// list / get / permissions
	st, out = c.do("GET", "/api/v1/plugins", "", nil)
	if st != 200 || len(out["items"].([]any)) != 1 {
		t.Fatal(st, out)
	}
	st, out = c.do("GET", "/api/v1/plugins/api.one", "", nil)
	if st != 200 || out["id"] != "api.one" {
		t.Fatal(st, out)
	}
	st, out = c.do("GET", "/api/v1/plugins/api.one/permissions", "", nil)
	if st != 200 || out["approved"] != false || out["permissions"] == nil {
		t.Fatal(st, out)
	}
	if rq, ok := out["requested"].(map[string]any); !ok || rq["serial.read"] != true {
		t.Fatalf("requested missing: %v", out)
	}
	if _, err := env.m.Requested("nope"); err == nil {
		t.Fatal("requested of unknown plugin")
	}
	st, out = c.do("GET", "/api/v1/plugins/nope", "", nil)
	if st != 404 || errCode(out) != "not_found" {
		t.Fatal(st, out)
	}
	st, _ = c.do("GET", "/api/v1/plugins/nope/permissions", "", nil)
	if st != 404 {
		t.Fatal(st)
	}
	// enable before approve -> 409 approval_required
	st, out = c.do("POST", "/api/v1/plugins/api.one/enable", "", nil)
	if st != 409 || errCode(out) != "approval_required" {
		t.Fatal(st, out)
	}
	st, out = c.do("POST", "/api/v1/plugins/api.one/approve", "application/json", []byte(`{"bogus":1}`))
	if st != 400 {
		t.Fatal(st, out)
	}
	st, out = c.do("POST", "/api/v1/plugins/api.one/approve", "application/json", []byte(`{"version":"0.0.9"}`))
	if st != 409 {
		t.Fatal(st, out)
	}
	st, out = c.do("POST", "/api/v1/plugins/api.one/approve", "", nil) // empty body OK
	if st != 200 || out["approved"] != true {
		t.Fatal(st, out)
	}
	st, out = c.do("POST", "/api/v1/plugins/api.one/enable", "", nil)
	if st != 200 || out["status"] != "enabled" {
		t.Fatal(st, out)
	}
	// update via upload, then rollback
	st, out = c.do("POST", "/api/v1/plugins/api.one/update", "application/octet-stream",
		pkgSpec{id: "api.one", version: "1.1.0", caps: "{serial.read: true}", wasm: initModule(false, "2")}.tgz(t))
	if st != 200 || out["version"] != "1.1.0" {
		t.Fatal(st, out)
	}
	st, out = c.do("POST", "/api/v1/plugins/api.one/rollback", "", nil)
	if st != 200 || out["version"] != "1.0.0" {
		t.Fatal(st, out)
	}
	// update from git (JSON body)
	fg.src = pkgSpec{id: "api.one", version: "1.2.0", caps: "{serial.read: true}", wasm: initModule(false, "3")}.dir(t)
	st, out = c.do("POST", "/api/v1/plugins/api.one/update", "application/json", []byte(`{"url":"https://git.example/a.git"}`))
	if st != 200 || out["version"] != "1.2.0" {
		t.Fatal(st, out)
	}
	st, _ = c.do("POST", "/api/v1/plugins/api.one/update", "application/json", []byte(`{`))
	if st != 400 {
		t.Fatal(st)
	}
	st, _ = c.do("POST", "/api/v1/plugins/api.one/update", "application/gzip", []byte("junk"))
	if st != 400 {
		t.Fatal(st)
	}
	st, out = c.do("POST", "/api/v1/plugins/api.one/disable", "", nil)
	if st != 200 || out["status"] != "disabled" {
		t.Fatal(st, out)
	}
	// install from git
	fg.src = pkgSpec{id: "api.git"}.dir(t)
	st, out = c.do("POST", "/api/v1/plugins/install-from-git", "application/json", []byte(`{"url":"https://git.example/b.git","ref":"main"}`))
	if st != 201 || out["source"] != "git:https://git.example/b.git@main" {
		t.Fatal(st, out)
	}
	st, out = c.do("POST", "/api/v1/plugins/install-from-git", "application/json", []byte(`{"url":"ftp://x"}`))
	if st != 400 {
		t.Fatal(st, out)
	}
	st, _ = c.do("POST", "/api/v1/plugins/install-from-git", "application/json", []byte(`[`))
	if st != 400 {
		t.Fatal(st)
	}
	// multipart without file part
	var mp2 bytes.Buffer
	mw2 := multipart.NewWriter(&mp2)
	mw2.WriteField("x", "y")
	mw2.Close()
	st, _ = c.do("POST", "/api/v1/plugins", mw2.FormDataContentType(), mp2.Bytes())
	if st != 400 {
		t.Fatal(st)
	}
	st, _ = c.do("POST", "/api/v1/plugins", "multipart/form-data", []byte("x"))
	if st != 400 {
		t.Fatal(st)
	}
	st, _ = c.do("POST", "/api/v1/plugins/inspect", "application/gzip", []byte("x"))
	if st != 400 {
		t.Fatal(st)
	}
	// remove
	st, _ = c.do("DELETE", "/api/v1/plugins/api.one", "", nil)
	if st != 204 {
		t.Fatal(st)
	}
	for _, p := range []string{"enable", "disable", "rollback", "approve"} {
		if st, _ := c.do("POST", "/api/v1/plugins/nope/"+p, "", nil); st != 404 {
			t.Errorf("%s: %d", p, st)
		}
	}
	if st, _ := c.do("DELETE", "/api/v1/plugins/nope", "", nil); st != 404 {
		t.Fatal(st)
	}
}

func TestAPIUploadTooLarge(t *testing.T) {
	env := newMgr(t, func(c *Config) { c.Limits.MaxArchiveBytes = 10 })
	mux := http.NewServeMux()
	env.m.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	big := make([]byte, 2<<20)
	copy(big, []byte{0x1f, 0x8b})
	st, out := apiClient{t, srv}.do("POST", "/api/v1/plugins", "application/gzip", big)
	if st != 413 && st != 400 {
		t.Fatal(st, out)
	}
}

func TestToAPIError(t *testing.T) {
	cases := []struct {
		err  error
		st   int
		code contracts.ErrorCode
	}{
		{contracts.Errf(contracts.ErrNotFound, "x"), 404, contracts.ErrNotFound},
		{contracts.Errf("weird", "x"), 500, "weird"},
		{&ValidationError{Problems: []string{"a"}}, 400, contracts.ErrInvalid},
		{archErr("x"), 400, contracts.ErrInvalid},
		{&http.MaxBytesError{Limit: 1}, 413, contracts.ErrResourceLimit},
		{errors.New("x"), 500, contracts.ErrInternal},
		{os.ErrPermission, 500, contracts.ErrInternal},
	}
	for _, c := range cases {
		st, ce := toAPIError(c.err)
		if st != c.st || ce.Code != c.code {
			t.Errorf("%v: %d %s", c.err, st, ce.Code)
		}
	}
}
