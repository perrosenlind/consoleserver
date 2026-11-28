// Package webui serves the embedded single-page web UI built into dist/ by
// the frontend (web/ → internal/app/webui/dist). Unknown paths fall back to
// index.html for client-side routing; compressible assets are gzipped.
package webui

import (
	"bytes"
	"compress/gzip"
	"embed"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"
)

//go:embed all:dist
var embedded embed.FS

// placeholder is served when the frontend has not been built.
const placeholder = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>csd</title></head>` +
	`<body><h1>csd</h1><p>The web UI has not been built. Run <code>make web</code>.</p>` +
	`<p>The REST API is at <a href="/api/v1/openapi.yaml">/api/v1</a>.</p></body></html>`

// Handler serves files from an fs.FS rooted at the SPA build output.
type Handler struct {
	fsys    fs.FS
	modTime time.Time
	mu      sync.Mutex
	gz      map[string][]byte // gzip cache: bounded by the embedded file set
}

// New returns a handler for the embedded dist/ directory.
func New() *Handler {
	sub, err := fs.Sub(embedded, "dist")
	if err != nil {
		panic(err) // dist is always embedded
	}
	return NewFS(sub)
}

// NewFS returns a handler for an arbitrary file system (tests, dev).
func NewFS(fsys fs.FS) *Handler {
	return &Handler{fsys: fsys, modTime: time.Now(), gz: map[string][]byte{}}
}

func compressible(ctype string) bool {
	return strings.HasPrefix(ctype, "text/") || strings.Contains(ctype, "javascript") ||
		strings.Contains(ctype, "json") || strings.Contains(ctype, "svg") || strings.Contains(ctype, "wasm") ||
		strings.Contains(ctype, "xml")
}

func (h *Handler) read(name string) ([]byte, bool) {
	if strings.HasPrefix(path.Base(name), ".") {
		return nil, false // never serve dotfiles (.keep etc.)
	}
	b, err := fs.ReadFile(h.fsys, name)
	if err != nil {
		return nil, false
	}
	return b, true
}

func (h *Handler) gzipped(name string, b []byte) []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	if z, ok := h.gz[name]; ok {
		return z
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	_, _ = zw.Write(b)
	_ = zw.Close()
	z := buf.Bytes()
	h.gz[name] = z
	return z
}

// ServeHTTP implements http.Handler.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	if name == "" {
		name = "index.html"
	}
	b, ok := h.read(name)
	if !ok {
		// Paths that look like files 404; everything else is a client route.
		// Client routes under popout/ always get the SPA (ids may contain dots).
		if path.Ext(name) != "" && name != "index.html" && !strings.HasPrefix(name, "popout/") {
			http.NotFound(w, r)
			return
		}
		name = "index.html"
		if b, ok = h.read(name); !ok {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			_, _ = w.Write([]byte(placeholder))
			return
		}
	}
	ctype := mime.TypeByExtension(path.Ext(name))
	if ctype == "" {
		ctype = http.DetectContentType(b)
	}
	w.Header().Set("Content-Type", ctype)
	if name == "index.html" {
		w.Header().Set("Cache-Control", "no-cache")
	} else if strings.HasPrefix(name, "assets/") {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable") // Vite hashed names
	} else {
		w.Header().Set("Cache-Control", "public, max-age=3600")
	}
	w.Header().Add("Vary", "Accept-Encoding")
	if compressible(ctype) && len(b) > 512 && acceptsGzip(r) {
		b = h.gzipped(name, b)
		w.Header().Set("Content-Encoding", "gzip")
	}
	http.ServeContent(w, r, name, h.modTime, bytes.NewReader(b))
}

func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		enc, q, _ := strings.Cut(strings.TrimSpace(part), ";")
		if strings.EqualFold(strings.TrimSpace(enc), "gzip") && strings.TrimSpace(q) != "q=0" {
			return true
		}
	}
	return false
}
