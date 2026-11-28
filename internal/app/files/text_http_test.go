package files

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestDetectLanguage(t *testing.T) {
	tests := map[string]string{
		"a.yaml": "yaml", "b.YML": "yaml", "c.json": "json", "fgt.conf": "config",
		"r1.cfg": "config", "run.sh": "shell", "x.py": "python", "Makefile": "makefile",
		"dir/Dockerfile": "dockerfile", "noext": "plaintext", "a.bin": "plaintext",
		"t.lua": "lua", "m.md": "markdown",
	}
	for in, want := range tests {
		if got := DetectLanguage(in); got != want {
			t.Errorf("DetectLanguage(%q)=%q want %q", in, got, want)
		}
	}
}

func TestETagAndNorm(t *testing.T) {
	e := ETagOf([]byte("x"))
	if !strings.HasPrefix(e, `"`) || len(e) != 34 {
		t.Fatalf("etag %s", e)
	}
	if ETagOf([]byte("x")) != e || ETagOf([]byte("y")) == e {
		t.Error("etag not deterministic/unique")
	}
	for _, in := range []string{e, strings.Trim(e, `"`), "W/" + e, " " + e + " "} {
		if normETag(in) != e {
			t.Errorf("normETag(%q)=%q", in, normETag(in))
		}
	}
}

func TestTextLoadSave(t *testing.T) {
	m, dir := newTestManager(t, func(c *Config) { c.MaxTextSize = 64 })
	ctx := context.Background()

	// Create-only.
	t1, err := m.SaveText(ctx, "configs/r1.cfg", "hostname r1\n", "")
	if err != nil {
		t.Fatal(err)
	}
	if t1.Language != "config" || t1.ETag != ETagOf([]byte("hostname r1\n")) || t1.Size != 12 {
		t.Fatalf("%+v", t1)
	}
	if _, err := m.SaveText(ctx, "configs/r1.cfg", "x", ""); code(err) != contracts.ErrConflict {
		t.Errorf("create-only on existing: %v", err)
	}
	// Optimistic concurrency.
	t2, err := m.SaveText(ctx, "configs/r1.cfg", "hostname r1b\n", t1.ETag)
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.SaveText(ctx, "configs/r1.cfg", "stale write", t1.ETag)
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrConflict || ce.Details["current_etag"] != t2.ETag {
		t.Fatalf("stale etag: %v", err)
	}
	if got, _ := m.ReadText(ctx, "configs/r1.cfg"); got != "hostname r1b\n" {
		t.Errorf("content %q", got)
	}
	if _, err := m.SaveText(ctx, "configs/r1.cfg", "forced", "*"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SaveText(ctx, "configs/new.cfg", "new", "*"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SaveText(ctx, "configs/gone.cfg", "x", `"abc"`); code(err) != contracts.ErrNotFound {
		t.Errorf("etag on missing: %v", err)
	}
	// Limits and binary.
	if _, err := m.SaveText(ctx, "configs/big", strings.Repeat("a", 65), "*"); code(err) != contracts.ErrResourceLimit {
		t.Errorf("big save: %v", err)
	}
	if _, err := m.SaveText(ctx, "configs/bin", "a\x00b", "*"); code(err) != contracts.ErrInvalid {
		t.Errorf("binary save: %v", err)
	}
	if _, err := m.SaveText(ctx, "../x", "a", "*"); code(err) != contracts.ErrInvalid {
		t.Errorf("traversal save: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "configs", "big.cfg"), bytes.Repeat([]byte("a"), 65), 0o600)
	if _, err := m.LoadText(ctx, "configs/big.cfg"); code(err) != contracts.ErrResourceLimit {
		t.Errorf("big load: %v", err)
	}
	os.WriteFile(filepath.Join(dir, "configs", "bin.cfg"), []byte{0xff, 0, 1}, 0o600)
	if _, err := m.LoadText(ctx, "configs/bin.cfg"); code(err) != contracts.ErrInvalid {
		t.Errorf("binary load: %v", err)
	}
	if _, err := m.SaveText(ctx, "configs/bin.cfg", "x", "*"); code(err) != contracts.ErrInvalid {
		t.Errorf("save over unreadable: %v", err)
	}
}

func TestHTTPStatus(t *testing.T) {
	tests := map[contracts.ErrorCode]int{
		contracts.ErrNotFound: 404, contracts.ErrInvalid: 400, contracts.ErrConflict: 409,
		contracts.ErrLocked: 409, contracts.ErrTXDenied: 409, contracts.ErrRiskBlocked: 403,
		contracts.ErrForbidden: 403, contracts.ErrApprovalRequired: 202, contracts.ErrResourceLimit: 429,
		contracts.ErrUnavailable: 503, contracts.ErrInternal: 500, "weird": 500,
	}
	for c, want := range tests {
		if got := HTTPStatus(c); got != want {
			t.Errorf("HTTPStatus(%s)=%d want %d", c, got, want)
		}
	}
}

func TestWriteError(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		code   contracts.ErrorCode
	}{
		{contracts.Errf(contracts.ErrNotFound, "x"), 404, contracts.ErrNotFound},
		{errors.New("plain"), 500, contracts.ErrInternal},
		{context.Canceled, 503, contracts.ErrUnavailable},
	} {
		rec := httptest.NewRecorder()
		WriteError(rec, tc.err)
		var body struct{ Error contracts.Error }
		json.Unmarshal(rec.Body.Bytes(), &body)
		if rec.Code != tc.status || body.Error.Code != tc.code {
			t.Errorf("%v: %d %s", tc.err, rec.Code, body.Error.Code)
		}
	}
}

type httpEnv struct {
	t   *testing.T
	m   *Manager
	dir string
	srv *httptest.Server
}

func newHTTPEnv(t *testing.T) *httpEnv {
	m, dir := newTestManager(t, func(c *Config) { c.Trash = true; c.MaxUploadSize = 1 << 16 })
	mux := http.NewServeMux()
	m.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &httpEnv{t: t, m: m, dir: dir, srv: srv}
}

func (e *httpEnv) do(method, path string, body io.Reader, hdr map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+path, body)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

func TestHTTPEndToEnd(t *testing.T) {
	e := newHTTPEnv(t)

	resp, b := e.do("GET", "/api/v1/files/categories", nil, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"firmware"`) {
		t.Fatalf("categories %d %s", resp.StatusCode, b)
	}

	// Raw upload.
	resp, b = e.do("PUT", "/api/v1/files/upload?path=firmware/fw.bin", strings.NewReader("0123456789"), nil)
	if resp.StatusCode != 201 || !strings.Contains(string(b), `"sha256":"84d89877f0d4041efb6bf91a16f0248f2fd573e6af05c19f96bedb9f882f7882"`) {
		t.Fatalf("upload %d %s", resp.StatusCode, b)
	}
	resp, _ = e.do("PUT", "/api/v1/files/upload?path=firmware/fw.bin", strings.NewReader("x"), nil)
	if resp.StatusCode != 409 {
		t.Errorf("re-upload %d", resp.StatusCode)
	}
	resp, _ = e.do("PUT", "/api/v1/files/upload?path=firmware/fw.bin&overwrite=1", strings.NewReader("x"),
		map[string]string{"X-Expected-SHA256": "deadbeef"})
	if resp.StatusCode != 400 {
		t.Errorf("checksum mismatch %d", resp.StatusCode)
	}
	resp, _ = e.do("PUT", "/api/v1/files/upload?path=firmware/huge", bytes.NewReader(make([]byte, 1<<16+1)), nil)
	if resp.StatusCode != 429 {
		t.Errorf("too large %d", resp.StatusCode)
	}

	// Download with Range.
	resp, b = e.do("GET", "/api/v1/files/download?path=firmware/fw.bin", nil, map[string]string{"Range": "bytes=2-4"})
	if resp.StatusCode != 206 || string(b) != "234" || resp.Header.Get("Content-Range") != "bytes 2-4/10" {
		t.Errorf("range %d %q %s", resp.StatusCode, b, resp.Header.Get("Content-Range"))
	}
	if !strings.Contains(resp.Header.Get("Content-Disposition"), "fw.bin") || resp.Header.Get("ETag") == "" {
		t.Errorf("headers %v", resp.Header)
	}
	resp, b = e.do("GET", "/api/v1/files/download?path=firmware/fw.bin&inline=1", nil, nil)
	if resp.StatusCode != 200 || string(b) != "0123456789" || !strings.HasPrefix(resp.Header.Get("Content-Disposition"), "inline") {
		t.Errorf("full %d", resp.StatusCode)
	}
	resp, b = e.do("GET", "/api/v1/files/content?path=firmware/fw.bin", nil, nil)
	if resp.StatusCode != 200 || string(b) != "0123456789" {
		t.Errorf("content alias %d", resp.StatusCode)
	}
	resp, b = e.do("HEAD", "/api/v1/files/download?path=firmware/fw.bin", nil, nil)
	if resp.StatusCode != 200 || len(b) != 0 {
		t.Errorf("head %d", resp.StatusCode)
	}
	resp, _ = e.do("GET", "/api/v1/files/download?path=../../etc/passwd", nil, nil)
	if resp.StatusCode != 400 {
		t.Errorf("traversal download %d", resp.StatusCode)
	}
	resp, _ = e.do("GET", "/api/v1/files/download?path=firmware", nil, nil)
	if resp.StatusCode != 400 {
		t.Errorf("dir download %d", resp.StatusCode)
	}

	// Multipart upload.
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	mw.WriteField("note", "ignored")
	fw, _ := mw.CreateFormFile("file", `C:\Users\x\r1.cfg`)
	fw.Write([]byte("hostname r1\n"))
	fw, _ = mw.CreateFormFile("file", "r2.cfg")
	fw.Write([]byte("hostname r2\n"))
	mw.Close()
	resp, b = e.do("POST", "/api/v1/files/upload?dir=configs", &mp, map[string]string{"Content-Type": mw.FormDataContentType()})
	if resp.StatusCode != 201 || !strings.Contains(string(b), `"path":"configs/r1.cfg"`) || !strings.Contains(string(b), "configs/r2.cfg") {
		t.Fatalf("multipart %d %s", resp.StatusCode, b)
	}
	resp, _ = e.do("POST", "/api/v1/files/upload?dir=configs", strings.NewReader("x"), map[string]string{"Content-Type": "text/plain"})
	if resp.StatusCode != 400 {
		t.Errorf("non-multipart %d", resp.StatusCode)
	}
	resp, _ = e.do("POST", "/api/v1/files/upload?dir=../x", strings.NewReader("x"), nil)
	if resp.StatusCode != 400 {
		t.Errorf("bad dir %d", resp.StatusCode)
	}
	mp.Reset()
	mw = multipart.NewWriter(&mp)
	mw.WriteField("note", "x")
	mw.Close()
	resp, _ = e.do("POST", "/api/v1/files/upload?dir=configs", &mp, map[string]string{"Content-Type": mw.FormDataContentType()})
	if resp.StatusCode != 400 {
		t.Errorf("no parts %d", resp.StatusCode)
	}
	mp.Reset()
	mw = multipart.NewWriter(&mp)
	fw, _ = mw.CreateFormFile("file", "r1.cfg")
	fw.Write([]byte("dup"))
	mw.Close()
	resp, _ = e.do("POST", "/api/v1/files/upload?dir=configs", &mp, map[string]string{"Content-Type": mw.FormDataContentType()})
	if resp.StatusCode != 409 {
		t.Errorf("multipart dup %d", resp.StatusCode)
	}
	resp, _ = e.do("POST", "/api/v1/files/upload?dir=configs", strings.NewReader("--b\r\nbad"), map[string]string{"Content-Type": "multipart/form-data; boundary=b"})
	if resp.StatusCode != 400 {
		t.Errorf("malformed multipart %d", resp.StatusCode)
	}

	// List / stat.
	resp, b = e.do("GET", "/api/v1/files/list?path=configs&limit=1", nil, nil)
	var page contracts.Page[Entry]
	json.Unmarshal(b, &page)
	if resp.StatusCode != 200 || len(page.Items) != 1 || page.NextCursor != "r1.cfg" {
		t.Errorf("list %d %s", resp.StatusCode, b)
	}
	resp, _ = e.do("GET", "/api/v1/files/list?path=nope", nil, nil)
	if resp.StatusCode != 404 {
		t.Errorf("list missing %d", resp.StatusCode)
	}
	resp, b = e.do("GET", "/api/v1/files/stat?path=configs/r1.cfg", nil, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"language":"config"`) {
		t.Errorf("stat %d %s", resp.StatusCode, b)
	}
	resp, _ = e.do("GET", "/api/v1/files/stat?path=/etc", nil, nil)
	if resp.StatusCode != 400 {
		t.Errorf("stat abs %d", resp.StatusCode)
	}

	// Mkdir / move / rename.
	resp, _ = e.do("POST", "/api/v1/files/mkdir", strings.NewReader(`{"path":"configs/lab/a","parents":true}`), nil)
	if resp.StatusCode != 201 {
		t.Errorf("mkdir %d", resp.StatusCode)
	}
	resp, _ = e.do("POST", "/api/v1/files/mkdir", strings.NewReader(`{"path":"configs/lab"}`), nil)
	if resp.StatusCode != 409 {
		t.Errorf("mkdir exists %d", resp.StatusCode)
	}
	resp, _ = e.do("POST", "/api/v1/files/mkdir", strings.NewReader(`{"bogus":1}`), nil)
	if resp.StatusCode != 400 {
		t.Errorf("mkdir bad json %d", resp.StatusCode)
	}
	resp, _ = e.do("POST", "/api/v1/files/move", strings.NewReader(`{"from":"configs/r2.cfg","to":"configs/lab/r2.cfg"}`), nil)
	if resp.StatusCode != 200 {
		t.Errorf("move %d", resp.StatusCode)
	}
	resp, _ = e.do("POST", "/api/v1/files/rename", strings.NewReader(`{"from":"configs/r1.cfg","to":"configs/lab/r2.cfg"}`), nil)
	if resp.StatusCode != 409 {
		t.Errorf("rename conflict %d", resp.StatusCode)
	}
	resp, _ = e.do("POST", "/api/v1/files/move", strings.NewReader(`not json`), nil)
	if resp.StatusCode != 400 {
		t.Errorf("move bad json %d", resp.StatusCode)
	}

	// Checksum.
	resp, b = e.do("GET", "/api/v1/files/checksum?path=configs/r1.cfg&algo=md5,sha1", nil, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"md5"`) || strings.Contains(string(b), `"sha256"`) {
		t.Errorf("checksum %d %s", resp.StatusCode, b)
	}
	resp, _ = e.do("GET", "/api/v1/files/checksum?path=configs/r1.cfg&algo=crc", nil, nil)
	if resp.StatusCode != 400 {
		t.Errorf("checksum bad algo %d", resp.StatusCode)
	}
	resp, _ = e.do("GET", "/api/v1/files/checksum?path=configs/none", nil, nil)
	if resp.StatusCode != 404 {
		t.Errorf("checksum missing %d", resp.StatusCode)
	}

	// Text editor.
	resp, b = e.do("GET", "/api/v1/files/text?path=configs/r1.cfg", nil, nil)
	var tf TextFile
	json.Unmarshal(b, &tf)
	if resp.StatusCode != 200 || tf.Content != "hostname r1\n" || resp.Header.Get("ETag") != tf.ETag {
		t.Fatalf("text get %d %s", resp.StatusCode, b)
	}
	resp, _ = e.do("GET", "/api/v1/files/text?path=configs/r1.cfg", nil, map[string]string{"If-None-Match": tf.ETag})
	if resp.StatusCode != 304 {
		t.Errorf("not modified %d", resp.StatusCode)
	}
	resp, _ = e.do("GET", "/api/v1/files/text?path=configs/none", nil, nil)
	if resp.StatusCode != 404 {
		t.Errorf("text missing %d", resp.StatusCode)
	}
	resp, b = e.do("PUT", "/api/v1/files/text?path=configs/r1.cfg", strings.NewReader(`{"content":"hostname r1x\n"}`),
		map[string]string{"If-Match": tf.ETag})
	if resp.StatusCode != 200 {
		t.Fatalf("text put %d %s", resp.StatusCode, b)
	}
	resp, b = e.do("PUT", "/api/v1/files/text?path=configs/r1.cfg", strings.NewReader(`{"content":"lost update","etag":`+jsonStr(tf.ETag)+`}`), nil)
	if resp.StatusCode != 409 || !strings.Contains(string(b), "current_etag") {
		t.Errorf("text conflict %d %s", resp.StatusCode, b)
	}
	resp, _ = e.do("PUT", "/api/v1/files/text?path=configs/r1.cfg", strings.NewReader(`{`), nil)
	if resp.StatusCode != 400 {
		t.Errorf("text bad json %d", resp.StatusCode)
	}

	// Delete -> trash -> restore -> empty.
	resp, _ = e.do("DELETE", "/api/v1/files?path=configs/lab", nil, nil)
	if resp.StatusCode != 409 {
		t.Errorf("delete non-empty %d", resp.StatusCode)
	}
	resp, _ = e.do("DELETE", "/api/v1/files?path=configs/lab&recursive=1", nil, nil)
	if resp.StatusCode != 204 {
		t.Errorf("delete %d", resp.StatusCode)
	}
	resp, b = e.do("GET", "/api/v1/files/trash", nil, nil)
	var trash contracts.Page[TrashItem]
	json.Unmarshal(b, &trash)
	if resp.StatusCode != 200 || len(trash.Items) != 1 || trash.Items[0].Path != "configs/lab" {
		t.Fatalf("trash %s", b)
	}
	resp, _ = e.do("POST", "/api/v1/files/trash/"+trash.Items[0].ID+"/restore", nil, nil)
	if resp.StatusCode != 200 {
		t.Errorf("restore %d", resp.StatusCode)
	}
	resp, _ = e.do("POST", "/api/v1/files/trash/nope/restore", nil, nil)
	if resp.StatusCode != 404 {
		t.Errorf("restore missing %d", resp.StatusCode)
	}
	e.do("DELETE", "/api/v1/files?path=configs/r1.cfg", nil, nil)
	resp, _ = e.do("DELETE", "/api/v1/files/trash?older_than=bogus", nil, nil)
	if resp.StatusCode != 400 {
		t.Errorf("empty bad %d", resp.StatusCode)
	}
	resp, b = e.do("DELETE", "/api/v1/files/trash?older_than=0s", nil, nil)
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"removed":1`) {
		t.Errorf("empty %d %s", resp.StatusCode, b)
	}
	resp, _ = e.do("DELETE", "/api/v1/files?path=firmware", nil, nil)
	if resp.StatusCode != 400 {
		t.Errorf("delete category %d", resp.StatusCode)
	}
}

func jsonStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
