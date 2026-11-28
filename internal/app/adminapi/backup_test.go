package adminapi

import (
	"archive/zip"
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func (e *env) createBackup(body any) map[string]any {
	e.t.Helper()
	return e.expect(e.do("POST", "/api/v1/backups", body), http.StatusCreated, "")
}

func manifestSections(m map[string]any) []string {
	var out []string
	for _, s := range m["manifest"].(map[string]any)["sections"].([]any) {
		out = append(out, s.(string))
	}
	return out
}

func TestBackupCreateListDownloadDelete(t *testing.T) {
	e := newEnv(t)
	m := e.createBackup(nil)
	if got := strings.Join(manifestSections(m), ","); got != "settings,devices" {
		t.Fatalf("default sections %s", got)
	}
	id := m["id"].(string)
	if m["manifest"].(map[string]any)["secrets_included"] != false {
		t.Fatal("secrets included")
	}
	m2 := e.createBackup(map[string]any{"include_bookmarks": true})
	if got := strings.Join(manifestSections(m2), ","); got != "settings,devices,bookmarks" {
		t.Fatalf("bookmarks sections %s", got)
	}
	m3 := e.createBackup(map[string]any{"sections": []string{"devices"}, "include_bookmarks": true})
	if got := strings.Join(manifestSections(m3), ","); got != "devices,bookmarks" {
		t.Fatalf("explicit sections %s", got)
	}
	e.expect(e.do("POST", "/api/v1/backups", map[string]any{"sections": []string{"nope"}}), 400, contracts.ErrInvalid)

	p := e.expect(e.do("GET", "/api/v1/backups", nil), 200, "")
	if n := len(p["items"].([]any)); n != 3 {
		t.Fatalf("list %d", n)
	}
	p = e.expect(e.do("GET", "/api/v1/backups?limit=2", nil), 200, "")
	if n := len(p["items"].([]any)); n != 2 || p["next_cursor"] == nil {
		t.Fatalf("page1 %v", p)
	}
	seen := p["items"].([]any)[1].(map[string]any)["id"].(string)
	p = e.expect(e.do("GET", "/api/v1/backups?limit=2&cursor="+p["next_cursor"].(string), nil), 200, "")
	if items := p["items"].([]any); len(items) != 1 || p["next_cursor"] != nil || items[0].(map[string]any)["id"].(string) <= seen {
		t.Fatalf("page2 %v", p)
	}
	e.expect(e.do("GET", "/api/v1/backups?x=1", nil), 400, contracts.ErrInvalid)
	e.expect(e.do("GET", "/api/v1/backups?limit=abc", nil), 400, contracts.ErrInvalid)

	w := e.do("GET", "/api/v1/backups/"+id+"/download", nil)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/zip" || !strings.Contains(w.Header().Get("Content-Disposition"), id+".zip") {
		t.Fatalf("download %d %v", w.Code, w.Header())
	}
	if _, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len())); err != nil {
		t.Fatal(err)
	}
	// Range support
	w = e.do("GET", "/api/v1/backups/"+id+"/download", nil, withHeader("Range", "bytes=0-3"))
	if w.Code != http.StatusPartialContent || w.Body.Len() != 4 {
		t.Fatalf("range %d %d", w.Code, w.Body.Len())
	}

	e.expect(e.do("GET", "/api/v1/backups/..%2f..%2fetc/download", nil), 404, contracts.ErrNotFound)
	e.expect(e.do("GET", "/api/v1/backups/bk-20260101T000000Z-00000000/download", nil), 404, contracts.ErrNotFound)
	e.expect(e.do("DELETE", "/api/v1/backups/"+id, nil), http.StatusNoContent, "")
	e.expect(e.do("DELETE", "/api/v1/backups/"+id, nil), 404, contracts.ErrNotFound)
	e.expect(e.do("DELETE", "/api/v1/backups/bad", nil), 404, contracts.ErrNotFound)
	// no temp leftovers
	ents, _ := os.ReadDir(e.bkDir)
	for _, en := range ents {
		if strings.HasPrefix(en.Name(), ".tmp") {
			t.Fatalf("leftover %s", en.Name())
		}
	}
}

func TestBackupRejectsSecrets(t *testing.T) {
	e := newEnv(t)
	for _, body := range []string{`{"include_secrets":true}`, `{"passphrase":"long-enough-pass"}`, `{"include_secrets":false,"passphrase":"x"}`} {
		m := e.expect(e.do("POST", "/api/v1/backups", body), 400, contracts.ErrInvalid)
		if !strings.Contains(m["error"].(map[string]any)["message"].(string), "csdctl") {
			t.Fatalf("%v", m)
		}
	}
	e.createBackup(`{"include_secrets":false,"passphrase":null}`)
	e.expect(e.do("POST", "/api/v1/backups", `{"include_plugin_binaries":true}`), 400, contracts.ErrInvalid)
	e.expect(e.do("POST", "/api/v1/backups", `{"bogus":1}`), 400, contracts.ErrInvalid)
	e.expect(e.do("POST", "/api/v1/backups", map[string]any{"sections": make([]string, 300)}), 400, contracts.ErrInvalid)
}

func TestBackupNotesWithoutBookmarks(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.BackupRegistry = nil })
	m := e.createBackup(map[string]any{"include_bookmarks": true})
	if m["notes"] == nil {
		t.Fatal("want note")
	}
}

// writeZip writes an archive with the given entries.
func writeZip(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		f, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(f, body)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestInspectArchive(t *testing.T) {
	cases := []struct {
		name    string
		entries map[string]string
		code    contracts.ErrorCode
	}{
		{"ok", map[string]string{"manifest.json": `{"format_version":1}`}, ""},
		{"flag", map[string]string{"manifest.json": `{"secrets_included":true}`}, contracts.ErrForbidden},
		{"entry", map[string]string{"manifest.json": `{}`, "secrets/secrets.sealed.json": "{}"}, contracts.ErrForbidden},
		{"entry dotslash", map[string]string{"manifest.json": `{}`, "./secrets/x": "{}"}, contracts.ErrForbidden},
		{"no manifest", map[string]string{"x": "y"}, contracts.ErrInvalid},
		{"bad manifest", map[string]string{"manifest.json": `{`}, contracts.ErrInvalid},
		{"big manifest", map[string]string{"manifest.json": strings.Repeat(" ", maxManifestBytes+1)}, contracts.ErrInvalid},
	}
	for _, c := range cases {
		b := writeZip(t, c.entries)
		_, err := inspectArchive(bytes.NewReader(b), int64(len(b)))
		got := contracts.ErrorCode("")
		if err != nil {
			got = AsCode(err)
		}
		if got != c.code {
			t.Errorf("%s: got %v", c.name, err)
		}
	}
	if _, err := inspectArchive(bytes.NewReader([]byte("junk")), 4); AsCode(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	many := map[string]string{"manifest.json": "{}"}
	for i := range maxArchiveEntries + 1 {
		many[filepath.Join("x", string(rune('a'+i%26)), strings.Repeat("y", i/26+1))] = ""
	}
	b := writeZip(t, many)
	if _, err := inspectArchive(bytes.NewReader(b), int64(len(b))); AsCode(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
}

func AsCode(err error) contracts.ErrorCode {
	if ce, ok := err.(*contracts.Error); ok {
		return ce.Code
	}
	return "other"
}

func (e *env) plantArchive(t *testing.T, entries map[string]string) string {
	id := "bk-20260101T000000Z-0000abcd"
	if err := os.WriteFile(filepath.Join(e.bkDir, id+".zip"), writeZip(t, entries), 0o600); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestSecretsArchiveNotServed(t *testing.T) {
	e := newEnv(t)
	id := e.plantArchive(t, map[string]string{"manifest.json": `{"secrets_included":true}`, "secrets/secrets.sealed.json": "SEALED"})
	w := e.do("GET", "/api/v1/backups/"+id+"/download", nil)
	e.expect(w, 403, contracts.ErrForbidden)
	if strings.Contains(w.Body.String(), "SEALED") {
		t.Fatal("sealed blob served")
	}
	e.expect(e.do("POST", "/api/v1/backups/restore", map[string]any{"backup_id": id}), 403, contracts.ErrForbidden)
	e.expect(e.do("POST", "/api/v1/backups/restore", map[string]any{"backup_id": id, "dry_run": true}), 403, contracts.ErrForbidden)
	// multipart upload of the same archive is refused too
	b, _ := os.ReadFile(filepath.Join(e.bkDir, id+".zip"))
	e.expect(e.upload(t, b, map[string]string{"dry_run": "1"}), 403, contracts.ErrForbidden)
}

func (e *env) upload(t *testing.T, archive []byte, fields map[string]string, opts ...reqOpt) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	if archive != nil {
		fw, _ := mw.CreateFormFile("file", "backup.zip")
		_, _ = fw.Write(archive)
	}
	_ = mw.Close()
	r := httptest.NewRequest("POST", "/api/v1/backups/restore", &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r = r.WithContext(authz.WithPrincipal(r.Context(), contracts.Principal{Name: "anonymous", Source: contracts.SourceREST}))
	for _, o := range opts {
		o(r)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, r)
	e.bodies.Write(w.Body.Bytes())
	return w
}

func TestRestore(t *testing.T) {
	e := newEnv(t)
	id := e.createBackup(nil)["id"].(string)
	e.secs["settings"].doc = map[string]string{"a": "changed", "b": "new"}

	// dry run by header: nothing changes
	rep := e.expect(e.do("POST", "/api/v1/backups/restore", map[string]any{"backup_id": id, "mode": "replace"}, withHeader("X-CSD-Dry-Run", "1")), 200, "")
	if rep["dry_run"] != true || e.secs["settings"].doc["a"] != "changed" {
		t.Fatalf("dry run %v", rep)
	}
	// real restore
	rep = e.expect(e.do("POST", "/api/v1/backups/restore", map[string]any{"backup_id": id, "mode": "replace"}), 200, "")
	if rep["dry_run"] != false || e.secs["settings"].doc["a"] != "settings" || len(e.secs["settings"].doc) != 1 {
		t.Fatalf("restore %v %v", rep, e.secs["settings"].doc)
	}
	// upload restore with fields
	b, _ := os.ReadFile(filepath.Join(e.bkDir, id+".zip"))
	w := e.upload(t, b, map[string]string{"dry_run": "true", "mode": "merge", "sections": "settings, devices", "ignore_unknown": "1"})
	rep = e.expect(w, 200, "")
	if rep["dry_run"] != true {
		t.Fatalf("%v", rep)
	}
	ents, _ := os.ReadDir(e.bkDir)
	for _, en := range ents {
		if strings.HasPrefix(en.Name(), ".tmp") {
			t.Fatalf("leftover %s", en.Name())
		}
	}

	errs := []struct {
		name   string
		w      *httptest.ResponseRecorder
		status int
		code   contracts.ErrorCode
	}{
		{"no id", e.do("POST", "/api/v1/backups/restore", `{}`), 400, contracts.ErrInvalid},
		{"empty", e.do("POST", "/api/v1/backups/restore", ``), 400, contracts.ErrInvalid},
		{"missing", e.do("POST", "/api/v1/backups/restore", map[string]any{"backup_id": "bk-20260101T000000Z-00000000"}), 404, contracts.ErrNotFound},
		{"bad mode", e.do("POST", "/api/v1/backups/restore", map[string]any{"backup_id": id, "mode": "x"}), 400, contracts.ErrInvalid},
		{"passphrase", e.do("POST", "/api/v1/backups/restore", map[string]any{"backup_id": id, "passphrase": "long-enough-pass"}), 400, contracts.ErrInvalid},
		{"many sections", e.do("POST", "/api/v1/backups/restore", map[string]any{"backup_id": id, "sections": make([]string, 300)}), 400, contracts.ErrInvalid},
		{"unknown section", e.do("POST", "/api/v1/backups/restore", map[string]any{"backup_id": id, "sections": []string{"nope"}}), 400, contracts.ErrInvalid},
		{"upload no file", e.upload(t, nil, map[string]string{"mode": "merge"}), 400, contracts.ErrInvalid},
		{"upload junk", e.upload(t, []byte("junk"), nil), 400, contracts.ErrInvalid},
		{"upload passphrase", e.upload(t, b, map[string]string{"passphrase": "x"}), 400, contracts.ErrInvalid},
		{"upload backup_id", e.upload(t, b, map[string]string{"backup_id": id}), 400, contracts.ErrInvalid},
		{"upload unknown", e.upload(t, b, map[string]string{"zzz": "1"}), 400, contracts.ErrInvalid},
		{"upload big field", e.upload(t, b, map[string]string{"mode": strings.Repeat("m", maxFormField+1)}), 400, contracts.ErrInvalid},
	}
	for _, c := range errs {
		t.Run(c.name, func(t *testing.T) {
			e.t = t
			e.expect(c.w, c.status, c.code)
		})
	}
	e.t = t
}

func TestRestoreUploadLimits(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.MaxUpload = 1024 })
	big := writeZip(t, map[string]string{"manifest.json": "{}", "pad": strings.Repeat("x", 4096)})
	// zip compresses, so use stored random-ish data
	big = append(big, bytes.Repeat([]byte{0xff}, 2048)...)
	w := e.upload(t, big, nil)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	// body beyond the MaxBytesReader limit
	w = e.upload(t, nil, map[string]string{"dry_run": strings.Repeat("1", 2<<20)})
	if w.Code != http.StatusRequestEntityTooLarge && w.Code != 400 {
		t.Fatalf("%d", w.Code)
	}
	// two files
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for range 2 {
		fw, _ := mw.CreateFormFile("file", "a.zip")
		_, _ = fw.Write([]byte("x"))
	}
	_ = mw.Close()
	r := httptest.NewRequest("POST", "/api/v1/backups/restore", &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	rw := httptest.NewRecorder()
	e.srv.ServeHTTP(rw, r)
	e.expect(rw, 400, contracts.ErrInvalid)
	// too many parts
	buf.Reset()
	mw = multipart.NewWriter(&buf)
	for range maxFormParts + 1 {
		_ = mw.WriteField("dry_run", "1")
	}
	_ = mw.Close()
	r = httptest.NewRequest("POST", "/api/v1/backups/restore", &buf)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	rw = httptest.NewRecorder()
	e.srv.ServeHTTP(rw, r)
	e.expect(rw, 400, contracts.ErrInvalid)
	// malformed multipart
	r = httptest.NewRequest("POST", "/api/v1/backups/restore", strings.NewReader("garbage"))
	r.Header.Set("Content-Type", "multipart/form-data")
	rw = httptest.NewRecorder()
	e.srv.ServeHTTP(rw, r)
	e.expect(rw, 400, contracts.ErrInvalid)
	r = httptest.NewRequest("POST", "/api/v1/backups/restore", strings.NewReader("--b\r\nbroken"))
	r.Header.Set("Content-Type", "multipart/form-data; boundary=b")
	rw = httptest.NewRecorder()
	e.srv.ServeHTTP(rw, r)
	e.expect(rw, 400, contracts.ErrInvalid)
}

func TestBackupBusy(t *testing.T) {
	e := newEnv(t)
	e.h.backSem <- struct{}{}
	e.expect(e.do("POST", "/api/v1/backups", nil), 429, contracts.ErrResourceLimit)
	e.expect(e.do("POST", "/api/v1/backups/restore", `{"backup_id":"x"}`), 429, contracts.ErrResourceLimit)
	<-e.h.backSem
}

func TestBackupExportFailure(t *testing.T) {
	e := newEnv(t)
	// Removing the directory breaks temp-file creation and listing.
	if err := os.RemoveAll(e.bkDir); err != nil {
		t.Fatal(err)
	}
	e.expect(e.do("POST", "/api/v1/backups", nil), 500, contracts.ErrInternal)
	e.expect(e.do("GET", "/api/v1/backups", nil), 500, contracts.ErrInternal)
}

func TestBackupNilDeps(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.Backup = nil })
	for _, rt := range [][2]string{{"GET", "/api/v1/backups"}, {"POST", "/api/v1/backups"}, {"POST", "/api/v1/backups/restore"},
		{"GET", "/api/v1/backups/x/download"}, {"DELETE", "/api/v1/backups/x"}} {
		d := errDetails(e.expect(e.do(rt[0], rt[1], nil), 503, contracts.ErrUnavailable))
		if d["component"] != "backup" {
			t.Fatalf("%v", d)
		}
	}
}

func TestNewValidation(t *testing.T) {
	e := newEnv(t)
	if _, err := New(Deps{Backup: e.h.d.Backup}); err == nil {
		t.Fatal("want BackupDir error")
	}
	if _, err := New(Deps{Diag: e.h.d.Diag}); err == nil {
		t.Fatal("want BundleDir error")
	}
	file := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(file, nil, 0o600)
	if _, err := New(Deps{Backup: e.h.d.Backup, BackupDir: filepath.Join(file, "x")}); err == nil {
		t.Fatal("want mkdir error")
	}
	if _, err := New(Deps{Diag: e.h.d.Diag, BundleDir: filepath.Join(file, "x")}); err == nil {
		t.Fatal("want mkdir error")
	}
	h, err := New(Deps{})
	if err != nil || h.d.MaxUpload != DefaultMaxUpload || h.d.BundlePrefix != DefaultBundlePrefix {
		t.Fatal(err)
	}
}
