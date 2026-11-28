package opsapi

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestDiagSources(t *testing.T) {
	e := newEnv(t)
	w := e.do("GET", "/api/v1/diagnostics/sources", nil)
	var s Sources
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	if len(s.Pcaps) != 1 || s.Pcaps[0].ID != "pcap/a.pcap" || len(s.Logs) != 2 || len(s.EventCategories) != len(EventCategories) || s.Errors != nil {
		t.Fatalf("%+v", s)
	}

	big := make([]PcapInfo, MaxPcaps+3)
	logs := make([]string, MaxLogs+3)
	e2 := newEnv(t, func(d *Deps) {
		d.Pcaps = PcapListerFunc(func(context.Context) ([]PcapInfo, error) { return big, nil })
		d.Logs = fakeLogs{logs}
	})
	s = Sources{}
	_ = json.Unmarshal(e2.do("GET", "/api/v1/diagnostics/sources", nil).Body.Bytes(), &s)
	if len(s.Pcaps) != MaxPcaps || len(s.Logs) != MaxLogs || len(s.Errors) != 1 {
		t.Fatalf("bounds %d %d %v", len(s.Pcaps), len(s.Logs), s.Errors)
	}

	e3 := newEnv(t, func(d *Deps) {
		d.Pcaps = PcapListerFunc(func(context.Context) ([]PcapInfo, error) { return nil, errBoom })
		d.Logs = nil
	})
	w = e3.do("GET", "/api/v1/diagnostics/sources", nil)
	if !strings.Contains(w.Body.String(), `"pcaps":[]`) || !strings.Contains(w.Body.String(), `"logs":[]`) || !strings.Contains(w.Body.String(), "pcaps unavailable") {
		t.Fatal(w.Body.String())
	}
}

func TestDiagBundle(t *testing.T) {
	e := newEnv(t)
	req := map[string]any{
		"from":         t0.Add(-time.Hour),
		"to":           t0,
		"console_logs": []map[string]string{{"session_id": "s1"}},
		"max_bytes":    1 << 20,
	}
	w := e.do("POST", "/api/v1/diagnostics/bundles", req)
	var b Bundle
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &b) != nil {
		t.Fatal(w.Code, w.Body.String())
	}
	if !bundleIDRe.MatchString(b.ID) || b.Filename != b.ID+".zip" || b.Size <= 0 || b.Manifest.TotalRedactions != 1 {
		t.Fatalf("%+v", b)
	}
	st, err := os.Stat(filepath.Join(e.diagDir, b.Filename))
	if err != nil || st.Size() != b.Size || st.Mode().Perm() != 0o640 {
		t.Fatal(st, err)
	}

	// download
	w = e.do("GET", "/api/v1/diagnostics/bundles/"+b.ID+"/download", nil)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/zip" || !strings.Contains(w.Header().Get("Content-Disposition"), b.Filename) {
		t.Fatal(w.Code, w.Header())
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		rc, _ := f.Open()
		c, _ := io.ReadAll(rc)
		_ = rc.Close()
		if strings.Contains(string(c), "hunter2") {
			t.Fatalf("%s not redacted", f.Name)
		}
	}

	// redact:true is fine, redact:false is refused
	req["redact"] = true
	if w := e.do("POST", "/api/v1/diagnostics/bundles", req); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	req["redact"] = false
	wantErr(t, e.do("POST", "/api/v1/diagnostics/bundles", req), 400, contracts.ErrInvalid)
	wantErr(t, e.do("POST", "/api/v1/diagnostics/bundles", `{"from":"x"}`), 400, contracts.ErrInvalid)
	wantErr(t, e.do("POST", "/api/v1/diagnostics/bundles", `{"unknown":1}`), 400, contracts.ErrInvalid)
	wantErr(t, e.do("POST", "/api/v1/diagnostics/bundles", ""), 400, contracts.ErrInvalid)
	// builder validation (to before from)
	wantErr(t, e.do("POST", "/api/v1/diagnostics/bundles", map[string]any{"from": t0, "to": t0.Add(-time.Hour), "events": true}), 400, contracts.ErrInvalid)

	// downloads: bad id, missing file, directory
	wantErr(t, e.do("GET", "/api/v1/diagnostics/bundles/..%2Fx/download", nil), 404, contracts.ErrNotFound)
	wantErr(t, e.do("GET", "/api/v1/diagnostics/bundles/diag-20261128T090000Z-00000000/download", nil), 404, contracts.ErrNotFound)
	dirID := "diag-20261128T090000Z-11111111"
	if err := os.Mkdir(filepath.Join(e.diagDir, dirID+".zip"), 0o750); err != nil {
		t.Fatal(err)
	}
	wantErr(t, e.do("GET", "/api/v1/diagnostics/bundles/"+dirID+"/download", nil), 404, contracts.ErrNotFound)
	// no temp leftovers
	ents, _ := os.ReadDir(e.diagDir)
	for _, en := range ents {
		if strings.HasPrefix(en.Name(), ".tmp") {
			t.Fatal("temp leftover", en.Name())
		}
	}
}

func TestDiagBundleDirGone(t *testing.T) {
	e := newEnv(t)
	if err := os.RemoveAll(e.diagDir); err != nil {
		t.Fatal(err)
	}
	wantErr(t, e.do("POST", "/api/v1/diagnostics/bundles", map[string]any{"from": t0.Add(-time.Hour), "to": t0, "events": true}), 500, contracts.ErrInternal)
	if err := os.WriteFile(e.diagDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	wantErr(t, e.do("GET", "/api/v1/diagnostics/bundles/diag-20261128T090000Z-00000000/download", nil), 500, contracts.ErrInternal)
}
