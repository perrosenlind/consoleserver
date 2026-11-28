package recovery

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func zsum(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }

// appZip builds an app backup archive; mutate may edit the manifest and entries before writing.
func appZip(t *testing.T, secrets bool, mutate func(m map[string]any, entries map[string][]byte)) []byte {
	t.Helper()
	entries := map[string][]byte{
		"sections/settings.json": []byte(`{"a":1}`),
		"sections/macros.json":   []byte(`[]`),
	}
	if secrets {
		entries["secrets/secrets.sealed.json"] = []byte(`{"sealed":"x"}`)
	}
	sums := map[string]any{}
	for n, b := range entries {
		sums[n] = zsum(b)
	}
	m := map[string]any{"format_version": 1, "product_version": "1.5.0", "created_at": "2026-11-28T10:00:00Z",
		"sections": []string{"settings", "macros"}, "secrets_included": secrets, "checksums": sums}
	if secrets {
		m["secrets_encryption"] = "argon2id+xchacha20poly1305"
	}
	if mutate != nil {
		mutate(m, entries)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for n, b := range entries {
		w, _ := zw.Create(n)
		_, _ = w.Write(b)
	}
	if _, ok := entries["manifest.json"]; !ok {
		mb, _ := json.Marshal(m)
		w, _ := zw.Create("manifest.json")
		_, _ = w.Write(mb)
	}
	_ = zw.Close()
	return buf.Bytes()
}

func (e *testEnv) putFile(rel string, b []byte) {
	e.t.Helper()
	p := filepath.Join(e.root, rel)
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, b, 0o640); err != nil {
		e.t.Fatal(err)
	}
}

func TestRestoreAppZIP(t *testing.T) {
	e := newTestEnv(t, false)
	e.putFile("var/lib/csd/app/backups/backup-20261128T100000Z.zip", appZip(t, true, nil))
	e.putFile("var/lib/csd/updates/backups/pre-update-1.5.0-20261128T090000Z.zip", appZip(t, false, nil))
	// An installer-style tar.gz in a csd-writable dir is neither listed nor restorable.
	e.putFile("var/lib/csd/app/backups/planted.tar.gz", []byte{0x1f, 0x8b, 0, 0})
	bs, err := e.srv.ListBackups()
	if err != nil || len(bs) != 2 {
		t.Fatalf("%v %+v", err, bs)
	}
	ids := map[string]string{}
	for _, b := range bs {
		ids[b.ID()] = b.Format
	}
	if ids["app/backup-20261128T100000Z.zip"] != FormatZIP || ids["updates/pre-update-1.5.0-20261128T090000Z.zip"] != FormatZIP {
		t.Fatalf("%v", ids)
	}
	page := e.get("/backups").Body.String()
	if !strings.Contains(page, "app/backup-20261128T100000Z.zip") || strings.Contains(page, "planted") {
		t.Fatal(page)
	}
	if _, err := e.srv.Restore(context.Background(), "app/planted.tar.gz"); err == nil || !strings.Contains(err.Error(), "only from") {
		t.Fatalf("planted tar accepted: %v", err)
	}
	rec := e.post(url.Values{"action": {"restore"}, "backup": {"app/backup-20261128T100000Z.zip"}, "confirm": {"yes"}})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "NOT restored") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if !e.runner.called("systemctl --no-block restart csd-app.service") {
		t.Fatalf("%v", e.runner.Calls())
	}
	// The staged archive is a valid app backup without secrets.
	staged := filepath.Join(e.root, "var/lib/csd", PendingRestore)
	a, err := validateAppZIP(staged)
	if err != nil || a.secrets || len(a.sections) != 2 {
		t.Fatalf("%+v %v", a, err)
	}
	if string(a.manifest["secrets_encryption"]) != "" || string(a.manifest["product_version"]) != `"1.5.0"` {
		t.Fatalf("manifest %s", a.manifest)
	}
	var meta PendingMeta
	b, _ := os.ReadFile(filepath.Join(e.root, "var/lib/csd", PendingRestoreMeta))
	if json.Unmarshal(b, &meta) != nil || meta.Source != "app/backup-20261128T100000Z.zip" || !meta.SecretsSkipped || meta.Mode != "replace" {
		t.Fatalf("%s", b)
	}
	// The current state was saved first; no root-only work file is left.
	found := false
	bs, _ = e.srv.ListBackups()
	for _, b := range bs {
		found = found || strings.HasPrefix(b.Name, "pre-restore-")
	}
	if !found {
		t.Fatal("no pre-restore backup")
	}
	if names, _ := os.ReadDir(filepath.Join(e.root, "var/lib/csd/recovery")); len(names) != 0 {
		for _, n := range names {
			if strings.HasPrefix(n.Name(), ".restore-") {
				t.Fatal("work copy left")
			}
		}
	}
	// Without secrets, no notice; a restart failure is reported.
	e.runner.on("systemctl --no-block restart", "x", errFake)
	msg, err := e.srv.Restore(context.Background(), "updates/pre-update-1.5.0-20261128T090000Z.zip")
	if err != nil || strings.Contains(msg, "NOT restored") || !strings.Contains(msg, "restarting csd-app failed") {
		t.Fatalf("%q %v", msg, err)
	}
}

func TestRestoreAppZIPRejects(t *testing.T) {
	cases := map[string][]byte{
		"checksum": appZip(t, false, func(_ map[string]any, en map[string][]byte) { en["sections/macros.json"] = []byte(`[1]`) }),
		"unknown entry": appZip(t, false, func(m map[string]any, en map[string][]byte) {
			en["../evil"] = []byte("x")
		}),
		"no manifest": func() []byte {
			var b bytes.Buffer
			zw := zip.NewWriter(&b)
			w, _ := zw.Create("sections/a.json")
			_, _ = w.Write([]byte("{}"))
			_ = zw.Close()
			return b.Bytes()
		}(),
		"format":       appZip(t, false, func(m map[string]any, _ map[string][]byte) { m["format_version"] = 9 }),
		"sections":     appZip(t, false, func(m map[string]any, _ map[string][]byte) { m["sections"] = []string{"settings"} }),
		"sections2":    appZip(t, false, func(m map[string]any, _ map[string][]byte) { m["sections"] = []string{"settings", "other"} }),
		"secrets flag": appZip(t, true, func(m map[string]any, _ map[string][]byte) { m["secrets_included"] = false }),
		"missing entry": appZip(t, false, func(m map[string]any, _ map[string][]byte) {
			m["checksums"].(map[string]any)["sections/gone.json"] = "sha256:00"
		}),
		"bad manifest": appZip(t, false, func(_ map[string]any, en map[string][]byte) { en["manifest.json"] = []byte("{") }),
		"plain":        []byte("hello world"),
		"truncated":    []byte("PK\x03\x04garbage"),
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t, false)
			e.putFile("var/lib/csd/app/backups/x.zip", b)
			if _, err := e.srv.Restore(context.Background(), "app/x.zip"); err == nil {
				t.Fatal("accepted")
			}
			if _, err := os.Stat(filepath.Join(e.root, "var/lib/csd", PendingRestore)); !os.IsNotExist(err) {
				t.Fatal("staged a rejected archive")
			}
		})
	}
	e := newTestEnv(t, false)
	for _, id := range []string{"nosuch/x.zip", "app/../x.zip", "app/missing.zip"} {
		if _, err := e.srv.Restore(context.Background(), id); err == nil {
			t.Errorf("%s accepted", id)
		}
	}
	// Symlinks are not followed.
	e.putFile("var/lib/csd/app/backups/real.zip", appZip(t, false, nil))
	_ = os.Symlink(filepath.Join(e.root, "var/lib/csd/app/backups/real.zip"), filepath.Join(e.root, "var/lib/csd/app/backups/link.zip"))
	if _, err := e.srv.Restore(context.Background(), "app/link.zip"); err == nil {
		t.Fatal("symlink followed")
	}
	// Too many entries.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := 0; i <= appMaxEntries; i++ {
		w, _ := zw.Create("sections/s" + strings.Repeat("a", i%60) + string(rune('a'+i%26)) + ".json")
		_, _ = w.Write([]byte("{}"))
	}
	_ = zw.Close()
	e.putFile("var/lib/csd/app/backups/many.zip", buf.Bytes())
	if _, err := e.srv.Restore(context.Background(), "app/many.zip"); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatal(err)
	}
	if _, err := validateAppZIP(filepath.Join(e.root, "nope.zip")); err == nil {
		t.Fatal("missing file")
	}
	if sniff(filepath.Join(e.root, "nope")) != "" {
		t.Fatal("sniff of missing file")
	}
	if err := copyLimited(filepath.Join(e.root, "var/lib/csd/app/backups/real.zip"), filepath.Join(e.root, "small"), 3); err == nil {
		t.Fatal("limit ignored")
	}
}
