package adminapi

import (
	"archive/zip"
	"bytes"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func bundleBody() map[string]any {
	return map[string]any{"from": t0.Add(-1e9 * 3600), "to": t0, "sessions": []string{"s1"}, "adapters": []string{"a1"},
		"events": true, "redact": true}
}

func TestBundleCreateListDownload(t *testing.T) {
	e := newEnv(t)
	m := e.expect(e.do("POST", "/api/v1/diagnostics-bundles", bundleBody()), http.StatusCreated, "")
	name := m["name"].(string)
	if m["file_path"] != "bundles/"+name || m["size"].(float64) <= 0 || m["manifest"] == nil {
		t.Fatalf("%v", m)
	}
	if fi, err := os.Stat(filepath.Join(e.diagDir, name)); err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("%v %v", fi, err)
	}
	p := e.expect(e.do("GET", "/api/v1/diagnostics-bundles", nil), 200, "")
	if len(p["items"].([]any)) != 1 {
		t.Fatalf("%v", p)
	}
	w := e.do("GET", "/api/v1/diagnostics-bundles/"+name+"/download", nil)
	if w.Code != 200 {
		t.Fatalf("%d", w.Code)
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		if strings.Contains(string(b), "hunter2") {
			t.Fatalf("unredacted console log in %s", f.Name)
		}
	}
	e.expect(e.do("GET", "/api/v1/diagnostics-bundles/x.zip/download", nil), 404, contracts.ErrNotFound)
	e.expect(e.do("GET", "/api/v1/diagnostics-bundles/diag-20260101T000000Z-00000000.zip/download", nil), 404, contracts.ErrNotFound)
	e.expect(e.do("GET", "/api/v1/diagnostics-bundles?x=1", nil), 400, contracts.ErrInvalid)
	e.expect(e.do("GET", "/api/v1/diagnostics-bundles?limit=-1", nil), 400, contracts.ErrInvalid)
}

func TestBundleErrors(t *testing.T) {
	e := newEnv(t)
	mod := func(k string, v any) map[string]any { b := bundleBody(); b[k] = v; return b }
	cases := []struct {
		name   string
		body   any
		status int
		code   contracts.ErrorCode
	}{
		{"redact off", mod("redact", false), 400, contracts.ErrInvalid},
		{"owner keys", mod("owner_keys", []string{"k"}), 400, contracts.ErrInvalid},
		{"syslog", mod("syslog_listener_ids", []string{"k"}), 400, contracts.ErrInvalid},
		{"bad range", mod("to", t0.Add(-1e9*7200)), 400, contracts.ErrInvalid},
		{"no bookmarks provider", mod("bookmarks", true), 503, contracts.ErrUnavailable},
		{"pcap unavailable", mod("pcap_ids", []string{"p1"}), 503, contracts.ErrUnavailable},
		{"too many", mod("sessions", make([]string, 1100)), 400, contracts.ErrInvalid},
		{"unknown field", mod("colour", "red"), 400, contracts.ErrInvalid},
		{"empty", ``, 400, contracts.ErrInvalid},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e.t = t
			e.expect(e.do("POST", "/api/v1/diagnostics-bundles", c.body), c.status, c.code)
		})
	}
	e.t = t
	ents, _ := os.ReadDir(e.diagDir)
	if len(ents) != 0 {
		t.Fatalf("leftovers %v", ents)
	}
	e.h.diagSem <- struct{}{}
	e.expect(e.do("POST", "/api/v1/diagnostics-bundles", bundleBody()), 429, contracts.ErrResourceLimit)
	<-e.h.diagSem
	_ = os.RemoveAll(e.diagDir)
	e.expect(e.do("POST", "/api/v1/diagnostics-bundles", bundleBody()), 500, contracts.ErrInternal)
	e.expect(e.do("GET", "/api/v1/diagnostics-bundles", nil), 500, contracts.ErrInternal)
}

func TestBundleNilDeps(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.Diag = nil })
	for _, rt := range [][2]string{{"GET", "/api/v1/diagnostics-bundles"}, {"POST", "/api/v1/diagnostics-bundles"},
		{"GET", "/api/v1/diagnostics-bundles/x/download"}} {
		d := errDetails(e.expect(e.do(rt[0], rt[1], nil), 503, contracts.ErrUnavailable))
		if d["component"] != "diagnostics" {
			t.Fatalf("%v", d)
		}
	}
}
