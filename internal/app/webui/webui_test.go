package webui

import (
	"compress/gzip"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func get(h *Handler, method, path, enc string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	if enc != "" {
		r.Header.Set("Accept-Encoding", enc)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestSPA(t *testing.T) {
	big := strings.Repeat("console.log('x');\n", 200)
	h := NewFS(fstest.MapFS{
		"index.html":         {Data: []byte("<!doctype html><div id=app></div>")},
		"assets/app-123.js":  {Data: []byte(big)},
		"assets/logo.png":    {Data: []byte("\x89PNG\r\n\x1a\n" + strings.Repeat("\x00", 2000))},
		"favicon.svg":        {Data: []byte("<svg/>")},
		".keep":              {Data: nil},
		"assets/.hidden.txt": {Data: []byte("secret")},
	})
	cases := []struct {
		method, path, enc string
		status            int
		ctype, cache      string
		gzip              bool
		body              string
	}{
		{"GET", "/", "", 200, "text/html", "no-cache", false, "<div id=app>"},
		{"GET", "/sessions/s1", "", 200, "text/html", "no-cache", false, "<div id=app>"},
		{"GET", "/workspaces/a/b", "gzip", 200, "text/html", "no-cache", false, "<div id=app>"},
		{"GET", "/assets/app-123.js", "gzip, br", 200, "javascript", "immutable", true, "console.log"},
		{"GET", "/assets/app-123.js", "", 200, "javascript", "immutable", false, "console.log"},
		{"GET", "/assets/app-123.js", "gzip;q=0", 200, "javascript", "immutable", false, "console.log"},
		{"GET", "/assets/logo.png", "gzip", 200, "image/png", "immutable", false, ""},
		{"GET", "/favicon.svg", "gzip", 200, "image/svg", "max-age=3600", false, "<svg/>"},
		{"GET", "/assets/missing.js", "", 404, "", "", false, ""},
		{"GET", "/.keep", "", 404, "", "", false, ""},
		{"GET", "/assets/.hidden.txt", "", 404, "", "", false, ""},
		{"GET", "/../../etc/passwd", "", 200, "text/html", "no-cache", false, "<div id=app>"},       // cleaned, SPA fallback
		{"GET", "/popout/session/01J.ABC", "", 200, "text/html", "no-cache", false, "<div id=app>"}, // SPA route with a dot
		{"GET", "/popout/session/s1", "", 200, "text/html", "no-cache", false, "<div id=app>"},
		{"HEAD", "/", "", 200, "text/html", "no-cache", false, ""},
		{"POST", "/", "", 405, "", "", false, ""},
	}
	for _, c := range cases {
		w := get(h, c.method, c.path, c.enc)
		if w.Code != c.status {
			t.Errorf("%s %s: %d", c.method, c.path, w.Code)
			continue
		}
		if c.status != 200 {
			continue
		}
		if !strings.Contains(w.Header().Get("Content-Type"), c.ctype) || !strings.Contains(w.Header().Get("Cache-Control"), c.cache) {
			t.Errorf("%s: headers %v", c.path, w.Header())
		}
		body := w.Body.String()
		if (w.Header().Get("Content-Encoding") == "gzip") != c.gzip {
			t.Errorf("%s: gzip=%v", c.path, !c.gzip)
		}
		if c.gzip {
			zr, err := gzip.NewReader(w.Body)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(zr)
			body = string(b)
		}
		if !strings.Contains(body, c.body) {
			t.Errorf("%s: body %q", c.path, body[:min(40, len(body))])
		}
	}
	// gzip cache reused
	get(h, "GET", "/assets/app-123.js", "gzip")
	if len(h.gz) != 1 {
		t.Fatalf("gzip cache %d", len(h.gz))
	}
}

func TestPlaceholderAndEmbedded(t *testing.T) {
	h := NewFS(fstest.MapFS{})
	w := get(h, "GET", "/anything", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "make web") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	// the embedded build (or placeholder when not built) always answers /
	if w := get(New(), "GET", "/", ""); w.Code != 200 {
		t.Fatalf("embedded: %d", w.Code)
	}
}
