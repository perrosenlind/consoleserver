package opsapi

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestBackupSections(t *testing.T) {
	e := newEnv(t)
	w := e.do("GET", "/api/v1/backup/sections", nil)
	var page contracts.Page[Section]
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Items) != 3 {
		t.Fatal(w.Code, w.Body.String())
	}
	if page.Items[0] != (Section{Name: "settings", Description: "General settings"}) || page.Items[1].Name != "devices" || page.NextCursor != "" {
		t.Fatalf("%+v", page)
	}
	// paging keeps registration order
	w = e.do("GET", "/api/v1/backup/sections?limit=2", nil)
	_ = json.Unmarshal(w.Body.Bytes(), &page)
	if len(page.Items) != 2 || page.NextCursor == "" {
		t.Fatalf("%+v", page)
	}
	w = e.do("GET", "/api/v1/backup/sections?limit=2&cursor="+page.NextCursor, nil)
	page = contracts.Page[Section]{}
	_ = json.Unmarshal(w.Body.Bytes(), &page)
	if len(page.Items) != 1 || page.Items[0].Name != "storage" || page.NextCursor != "" {
		t.Fatalf("%+v", page)
	}
	wantErr(t, e.do("GET", "/api/v1/backup/sections?limit=0", nil), 400, contracts.ErrInvalid)
}

func TestPageByIndex(t *testing.T) {
	items := []int{1, 2, 3}
	if p := pageByIndex(items, restx.PageQuery{Limit: 5, After: "junk"}); len(p.Items) != 3 {
		t.Fatal(p)
	}
	if p := pageByIndex(items, restx.PageQuery{Limit: 5, After: "9"}); len(p.Items) != 0 || p.NextCursor != "" {
		t.Fatal(p)
	}
}

func exportZip(t *testing.T, e *env, body any) []byte {
	t.Helper()
	w := e.do("POST", "/api/v1/backup/export", body)
	if w.Code != 200 {
		t.Fatalf("export %d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Content-Type") != "application/zip" {
		t.Fatal(w.Header())
	}
	_, params, err := mime.ParseMediaType(w.Header().Get("Content-Disposition"))
	if err != nil || params["filename"] != "csd-backup-20261128T090000Z.zip" {
		t.Fatalf("disposition %q", w.Header().Get("Content-Disposition"))
	}
	return w.Body.Bytes()
}

func TestBackupExport(t *testing.T) {
	e := newEnv(t)
	b := exportZip(t, e, map[string]any{"sections": []string{"settings", "devices"}})
	man, err := inspectArchive(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(man.Sections) != 2 || man.SecretsIncluded {
		t.Fatalf("%+v %v", man, err)
	}
	// empty body exports everything
	w := e.do("POST", "/api/v1/backup/export", nil)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	// include_secrets:false is fine
	exportZip(t, e, map[string]any{"include_secrets": false, "passphrase": nil})

	for _, body := range []string{`{"include_secrets":true}`, `{"passphrase":"s3cret"}`} {
		ce := wantErr(t, e.do("POST", "/api/v1/backup/export", body), 400, contracts.ErrInvalid)
		if ce.Message != msgSecretsCSDCTL {
			t.Fatal(ce)
		}
	}
	wantErr(t, e.do("POST", "/api/v1/backup/export", `{"bogus":1}`), 400, contracts.ErrInvalid)
	wantErr(t, e.do("POST", "/api/v1/backup/export", map[string]any{"sections": []string{"nope"}}), 400, contracts.ErrInvalid)
	many := make([]string, maxSections+1)
	wantErr(t, e.do("POST", "/api/v1/backup/export", map[string]any{"sections": many}), 400, contracts.ErrInvalid)
	// temp files are cleaned up
	if ents, _ := os.ReadDir(e.tmpDir); len(ents) != 0 {
		t.Fatalf("leftover temp files %v", ents)
	}
}

func TestBackupExportLimits(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.MaxExport = 10 })
	wantErr(t, e.do("POST", "/api/v1/backup/export", map[string]any{}), http.StatusTooManyRequests, contracts.ErrResourceLimit)
	e2 := newEnv(t, func(d *Deps) { d.TempDir = "/nonexistent-dir-for-test" })
	wantErr(t, e2.do("POST", "/api/v1/backup/export", map[string]any{}), 500, contracts.ErrInternal)
	wantErr(t, e2.upload("/api/v1/backup/import", [][2]string{{"file", "x"}}), 500, contracts.ErrInternal)
}

func zipOf(t *testing.T, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for n, c := range files {
		fw, err := zw.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write([]byte(c))
	}
	_ = zw.Close()
	return buf.String()
}

func TestBackupImport(t *testing.T) {
	e := newEnv(t)
	arch := string(exportZip(t, e, map[string]any{}))
	e.secs["settings"].doc = map[string]string{"a": "changed"}

	// dry run (default) reports without applying
	w := e.upload("/api/v1/backup/import?mode=merge&skip_secrets=1", [][2]string{{"file", arch}})
	var rep backup.ImportReport
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &rep) != nil || !rep.DryRun || rep.Mode != backup.ModeMerge || len(rep.Sections) != 3 {
		t.Fatal(w.Code, w.Body.String())
	}
	if e.secs["settings"].doc["a"] != "changed" {
		t.Fatal("dry run applied")
	}
	// apply a subset in replace mode
	w = e.upload("/api/v1/backup/import?mode=replace&dry_run=0&sections=settings,%20&skip_secrets=1", [][2]string{{"file", arch}})
	rep = backup.ImportReport{}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &rep) != nil || rep.DryRun {
		t.Fatal(w.Code, w.Body.String())
	}
	if e.secs["settings"].doc["a"] != "settings" {
		t.Fatal("import not applied", e.secs["settings"].doc)
	}
	if ents, _ := os.ReadDir(e.tmpDir); len(ents) != 0 {
		t.Fatalf("leftover temp files %v", ents)
	}

	tests := []struct {
		name   string
		query  string
		parts  [][2]string
		status int
		code   contracts.ErrorCode
		msg    string
	}{
		{"bad mode", "?mode=x", [][2]string{{"file", arch}}, 400, contracts.ErrInvalid, ""},
		{"bad dry_run", "?dry_run=maybe", [][2]string{{"file", arch}}, 400, contracts.ErrInvalid, ""},
		{"bad ignore_unknown", "?ignore_unknown=maybe", [][2]string{{"file", arch}}, 400, contracts.ErrInvalid, ""},
		{"bad skip_secrets", "?skip_secrets=x", [][2]string{{"file", arch}}, 400, contracts.ErrInvalid, ""},
		{"secrets wanted", "?skip_secrets=0", [][2]string{{"file", arch}}, 400, contracts.ErrInvalid, msgSecretsCSDCTL},
		{"passphrase query", "?passphrase=x", [][2]string{{"file", arch}}, 400, contracts.ErrInvalid, msgSecretsCSDCTL},
		{"passphrase part", "", [][2]string{{"passphrase", "x"}, {"file", arch}}, 400, contracts.ErrInvalid, msgSecretsCSDCTL},
		{"unknown part", "", [][2]string{{"mode", "merge"}}, 400, contracts.ErrInvalid, ""},
		{"no file", "", nil, 400, contracts.ErrInvalid, ""},
		{"two files", "", [][2]string{{"file", arch}, {"file", arch}}, 400, contracts.ErrInvalid, ""},
		{"not a zip", "", [][2]string{{"file", "garbage"}}, 400, contracts.ErrInvalid, ""},
		{"unknown section", "?sections=nope", [][2]string{{"file", arch}}, 400, contracts.ErrInvalid, ""},
		{"secrets manifest", "", [][2]string{{"file", zipOf(t, map[string]string{"manifest.json": `{"format_version":1,"secrets_included":true}`})}}, 403, contracts.ErrForbidden, msgSecretsCSDCTL},
		{"secrets entry", "", [][2]string{{"file", zipOf(t, map[string]string{"manifest.json": `{"format_version":1}`, "secrets/secrets.sealed.json": "{}"})}}, 403, contracts.ErrForbidden, msgSecretsCSDCTL},
		{"no manifest", "", [][2]string{{"file", zipOf(t, map[string]string{"sections/a.json": "{}"})}}, 400, contracts.ErrInvalid, ""},
		{"bad manifest", "", [][2]string{{"file", zipOf(t, map[string]string{"manifest.json": "{"})}}, 400, contracts.ErrInvalid, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ce := wantErr(t, e.upload("/api/v1/backup/import"+tc.query, tc.parts), tc.status, tc.code)
			if tc.msg != "" && ce.Message != tc.msg {
				t.Fatal(ce)
			}
		})
	}
	many := strings.Repeat("a,", maxSections+1)
	wantErr(t, e.upload("/api/v1/backup/import?sections="+many, [][2]string{{"file", arch}}), 400, contracts.ErrInvalid)

	// JSON body instead of multipart
	wantErr(t, e.do("POST", "/api/v1/backup/import", `{}`), 400, contracts.ErrInvalid)
	// malformed multipart
	r := httptest.NewRequest("POST", "/api/v1/backup/import", strings.NewReader("--x\r\nbroken"))
	r.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	rr := httptest.NewRecorder()
	e.srv.ServeHTTP(rr, r)
	wantErr(t, rr, 400, contracts.ErrInvalid)
	r = httptest.NewRequest("POST", "/api/v1/backup/import", strings.NewReader("x"))
	r.Header.Set("Content-Type", "multipart/form-data")
	rr = httptest.NewRecorder()
	e.srv.ServeHTTP(rr, r)
	wantErr(t, rr, 400, contracts.ErrInvalid)
}

func TestBackupImportTooLarge(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.MaxUpload = 16 })
	w := e.upload("/api/v1/backup/import", [][2]string{{"file", strings.Repeat("x", 64)}})
	wantErr(t, w, http.StatusRequestEntityTooLarge, contracts.ErrResourceLimit)
	// body beyond the MaxBytesReader bound
	w = e.upload("/api/v1/backup/import", [][2]string{{"file", strings.Repeat("x", 2<<20)}})
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatal(w.Code, w.Body.String())
	}
	if ents, _ := os.ReadDir(e.tmpDir); len(ents) != 0 {
		t.Fatalf("leftover temp files %v", ents)
	}
}

func TestBackupImportServiceError(t *testing.T) {
	// A registry whose import fails (no transactor -> unavailable on apply).
	e := newEnv(t)
	arch := string(exportZip(t, e, map[string]any{}))
	svc, _ := backup.New(backup.Config{Registry: e.reg})
	e.h.d.Backup = svc
	wantErr(t, e.upload("/api/v1/backup/import?dry_run=0", [][2]string{{"file", arch}}), 503, contracts.ErrUnavailable)
	_ = context.Background()
}

func TestInspectArchiveLimits(t *testing.T) {
	files := map[string]string{}
	for i := 0; i <= maxArchiveEntries; i++ {
		files[strings.Repeat("d", 1+i%5)+"/"+string(rune('a'+i%26))+string(rune('a'+(i/26)%26))+string(rune('a'+i/676))] = ""
	}
	z := zipOf(t, files)
	if _, err := inspectArchive(strings.NewReader(z), int64(len(z))); err == nil {
		t.Fatal("too many entries accepted")
	}
	big := zipOf(t, map[string]string{"manifest.json": strings.Repeat(" ", maxManifestBytes+1)})
	if _, err := inspectArchive(strings.NewReader(big), int64(len(big))); err == nil {
		t.Fatal("huge manifest accepted")
	}
	back := zipOf(t, map[string]string{"manifest.json": "{}", `.\secrets\x`: "1"})
	if _, err := inspectArchive(strings.NewReader(back), int64(len(back))); err != errSecretsArchive {
		t.Fatal("backslash secrets path accepted", err)
	}
}

func TestLastRestore(t *testing.T) {
	dir := t.TempDir()
	e := newEnv(t, func(d *Deps) { d.RestoreDir = dir })
	wantErr(t, e.do("GET", "/api/v1/backup/last-restore", nil), 404, contracts.ErrNotFound)
	res := backup.RestoreResult{Status: backup.RestoreApplied, Archive: "applied-20260102T030405Z.zip", Mode: backup.ModeReplace, SecretsSkipped: true}
	b, _ := json.Marshal(res)
	if err := os.WriteFile(dir+"/"+backup.LastRestoreName, b, 0o600); err != nil {
		t.Fatal(err)
	}
	w := e.do("GET", "/api/v1/backup/last-restore", nil)
	var got backup.RestoreResult
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &got) != nil || got.Archive != res.Archive || !got.SecretsSkipped {
		t.Fatal(w.Code, w.Body.String())
	}
	_ = os.WriteFile(dir+"/"+backup.LastRestoreName, []byte("{"), 0o600)
	if w := e.do("GET", "/api/v1/backup/last-restore", nil); w.Code < 400 {
		t.Fatal(w.Code)
	}
	wantErr(t, newEnv(t).do("GET", "/api/v1/backup/last-restore", nil), 503, contracts.ErrUnavailable)
	if w := newEnv(t, func(d *Deps) { d.RestoreDir = dir; d.Authz = denyAll{} }).do("GET", "/api/v1/backup/last-restore", nil); w.Code != 403 {
		t.Fatal(w.Code)
	}
}
