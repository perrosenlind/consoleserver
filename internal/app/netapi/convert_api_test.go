package netapi

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/pcapconv"
)

// multipartReq builds a multipart body; fields are written after the file
// (the Network UI's order).
func multipartReq(t *testing.T, file string, withFile bool, fields ...string) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if withFile {
		fw, err := mw.CreateFormFile("file", "console.txt")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write([]byte(file))
	}
	for i := 0; i+1 < len(fields); i += 2 {
		_ = mw.WriteField(fields[i], fields[i+1])
	}
	_ = mw.Close()
	return &buf, mw.FormDataContentType()
}

func (e *env) doMultipart(target string, body *bytes.Buffer, ct string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", target, body)
	r.RemoteAddr = testPrincipal.Remote
	r.Header.Set("Content-Type", ct)
	r = r.WithContext(authz.WithPrincipal(r.Context(), testPrincipal))
	w := httptest.NewRecorder()
	e.mux.ServeHTTP(w, r)
	return w
}

func TestCaptureConvertMultipart(t *testing.T) {
	e := newEnv(t, nil)
	sample := readTestdata(t, "fortigate_v6_any.txt")
	body, ct := multipartReq(t, sample, true, "format", "pcap", "name", "lab dump")
	w := e.doMultipart("/api/v1/captures/convert", body, ct)
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	file := out["file"].(map[string]any)
	stats := out["stats"].(map[string]any)
	if file["path"] != "pcap/lab_dump.pcap" || file["name"] != "lab_dump.pcap" || file["size"].(float64) <= 0 {
		t.Fatalf("file %v", file)
	}
	for _, k := range []string{"lines", "long_lines", "packets", "bytes", "truncated", "synthesized", "skipped", "skip_reasons", "interfaces"} {
		if _, ok := stats[k]; !ok {
			t.Errorf("stats missing %s: %v", k, stats)
		}
	}
	if stats["packets"].(float64) < 1 || out["format"] != "pcap" || out["converter"] != "fortigate.sniffer" {
		t.Fatalf("%v", out)
	}
	n, ng := readPcap(t, e.files, "pcap/lab_dump.pcap")
	if n != int(stats["packets"].(float64)) || ng {
		t.Fatalf("packets %d pcapng=%v", n, ng)
	}
	// Default format is pcapng; the alias path works too.
	body, ct = multipartReq(t, sample, true)
	w = e.doMultipart("/api/v1/pcap/captures/convert", body, ct)
	if w.Code != 201 || !strings.Contains(w.Body.String(), `.pcapng"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	body, ct = multipartReq(t, sample, true, "format", "pcap")
	if w = e.doMultipart("/api/v1/pcap/convert", body, ct); w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestCaptureConvertMultipartErrors(t *testing.T) {
	e := newEnv(t, func(d *Deps) { d.MaxConvertInput = 64 })
	for _, tc := range []struct {
		name   string
		file   string
		with   bool
		fields []string
		code   int
	}{
		{"no file", "", false, []string{"format", "pcap"}, 400},
		{"unknown field", "x", true, []string{"evil", "1"}, 400},
		{"big field", "x", true, []string{"name", strings.Repeat("a", maxConvertField+1)}, 400},
		{"too large", strings.Repeat("x", 65), true, nil, 413},
		{"bad format", "x", true, []string{"format", "gif"}, 400},
		{"no packets", "hello\n", true, []string{"converter", "tcpdump.hex", "link_type", "raw", "format", "pcap"}, 400},
	} {
		body, ct := multipartReq(t, tc.file, tc.with, tc.fields...)
		if w := e.doMultipart("/api/v1/captures/convert", body, ct); w.Code != tc.code {
			t.Errorf("%s: %d %s", tc.name, w.Code, w.Body.String())
		}
	}
	// Two files, too many parts, malformed body.
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for range 2 {
		fw, _ := mw.CreateFormFile("file", "a.txt")
		_, _ = fw.Write([]byte("x"))
	}
	_ = mw.Close()
	if w := e.doMultipart("/api/v1/captures/convert", &buf, mw.FormDataContentType()); w.Code != 400 {
		t.Errorf("two files: %d", w.Code)
	}
	buf.Reset()
	mw = multipart.NewWriter(&buf)
	for range maxConvertParts + 1 {
		_ = mw.WriteField("format", "pcap")
	}
	_ = mw.Close()
	if w := e.doMultipart("/api/v1/captures/convert", &buf, mw.FormDataContentType()); w.Code != 400 {
		t.Errorf("parts: %d", w.Code)
	}
	if w := e.doMultipart("/api/v1/captures/convert", bytes.NewBufferString("garbage"), "multipart/form-data; boundary=zz"); w.Code != 400 {
		t.Errorf("malformed: %d", w.Code)
	}
	if w := e.doMultipart("/api/v1/captures/convert", bytes.NewBufferString("x"), "multipart/form-data"); w.Code != 400 {
		t.Errorf("no boundary: %d", w.Code)
	}
	// Body over the transport bound while reading the file part.
	big, ct := multipartReq(t, strings.Repeat("y", 200<<10), true)
	if w := e.doMultipart("/api/v1/captures/convert", big, ct); w.Code != 413 {
		t.Errorf("max bytes: %d %s", w.Code, w.Body.String())
	}
}

func TestCaptureConvertJSON(t *testing.T) {
	e := newEnv(t, nil)
	e.logs.text = readTestdata(t, "fortigate_v6_any.txt")
	w := e.do("POST", "/api/v1/captures/convert", `{"session_id":"s1","from":"2026-11-28T09:00:00Z","to":"2026-11-28T09:30:00Z","format":"pcapng","name":"sess"}`)
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	var out CaptureConvertResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.File.Path != "pcap/sess.pcapng" || out.Stats.Packets < 1 || e.logs.id != "s1" {
		t.Fatalf("%+v %v", out, err)
	}
	for _, body := range []string{`{"format":"pcap"}`, `{"session_id":"s1","bogus":1}`, ``} {
		if w := e.do("POST", "/api/v1/captures/convert", body); w.Code != 400 {
			t.Errorf("%q: %d", body, w.Code)
		}
	}
}

func TestStatsJSON(t *testing.T) {
	s := statsJSON(pcapconv.Stats{Packets: 2, SkipReasons: map[pcapconv.SkipReason]int{"bad_hex": 1}})
	b, _ := json.Marshal(s)
	if !strings.Contains(string(b), `"skip_reasons":{"bad_hex":1}`) || !strings.Contains(string(b), `"interfaces":[]`) {
		t.Fatal(string(b))
	}
	if err := (errConvertTooLarge{1}).Error(); err == "" {
		t.Fatal("empty")
	}
}
