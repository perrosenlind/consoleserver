package transfer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// httpServer serves the chroot over HTTP(S): GET/HEAD downloads (Range via
// http.ServeContent), optional PUT uploads, optional directory listing.
type httpServer struct {
	b    *base
	mu   sync.Mutex
	srvs []*http.Server
	wg   sync.WaitGroup
}

func (h *httpServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !h.b.acquire() {
		http.Error(w, "too many connections", http.StatusServiceUnavailable)
		return
	}
	defer h.b.release()
	user, ok := h.auth(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="csd", charset="UTF-8"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	rel, err := h.b.root.rel(r.URL.Path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.get(w, r, rel)
	case http.MethodPut:
		h.put(w, r, rel, user)
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// auth: with users configured, Basic auth is required unless Anonymous is
// set (anonymous is then read-only).
func (h *httpServer) auth(r *http.Request) (*ServerUser, bool) {
	if len(h.b.cfg.Users) == 0 {
		return nil, true
	}
	user, pass, ok := r.BasicAuth()
	if ok {
		if u, ok := h.b.authPassword(r.Context(), user, pass); ok {
			return u, true
		}
		return nil, false
	}
	if h.b.cfg.Anonymous {
		return &ServerUser{Username: "anonymous", ReadOnly: true}, true
	}
	return nil, false
}

func (h *httpServer) get(w http.ResponseWriter, r *http.Request, rel string) {
	f, err := h.b.root.r.Open(rel)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if fi.IsDir() {
		if !h.b.cfg.Listing {
			http.NotFound(w, r)
			return
		}
		h.list(w, f, r.URL.Path)
		return
	}
	if !fi.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	h.b.downloads.Add(1)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, fi.Name(), fi.ModTime(), f)
}

func (h *httpServer) list(w http.ResponseWriter, f *os.File, urlPath string) {
	ents, _ := f.ReadDir(2000)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for _, e := range ents {
		if hidden(e.Name()) {
			continue
		}
		name := e.Name()
		if e.IsDir() {
			name += "/"
		}
		_, _ = w.Write([]byte(name + "\n"))
	}
}

func (h *httpServer) put(w http.ResponseWriter, r *http.Request, rel string, u *ServerUser) {
	if !h.b.canWrite(u) {
		http.Error(w, "uploads disabled", http.StatusForbidden)
		return
	}
	if max := h.b.cfg.MaxFileSize; max > 0 && r.ContentLength > max {
		http.Error(w, "file too large", http.StatusRequestEntityTooLarge)
		return
	}
	up, err := h.b.root.create(rel, h.b.cfg.MaxFileSize, h.b.quota)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			http.Error(w, "parent directory not found", http.StatusNotFound)
			return
		}
		http.Error(w, "cannot create file", http.StatusBadRequest)
		return
	}
	if _, err := copyCtx(r.Context(), up, r.Body); err != nil {
		up.Abort()
		if ce, ok := err.(*contracts.Error); ok && ce.Code == contracts.ErrResourceLimit {
			http.Error(w, ce.Message, http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "upload failed", http.StatusBadRequest)
		return
	}
	if err := up.Commit(); err != nil {
		http.Error(w, "upload failed", http.StatusInternalServerError)
		return
	}
	h.b.uploads.Add(1)
	w.WriteHeader(http.StatusCreated)
}

func (h *httpServer) listen(_ context.Context, addrs []string) ([]string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var tc *tls.Config
	if h.b.cfg.Protocol == SrvHTTPS {
		cert, err := loadOrCreateCert(h.b.cfg, h.b.deps.stateDir)
		if err != nil {
			return nil, err
		}
		tc = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}
	var got []string
	for _, a := range addrs {
		ln, err := net.Listen("tcp", a)
		if err != nil {
			return nil, bindHint(a, err)
		}
		idle := time.Duration(h.b.cfg.IdleTimeout)
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: idle,
			MaxHeaderBytes: 16 << 10, TLSConfig: tc}
		h.srvs = append(h.srvs, srv)
		got = append(got, ln.Addr().String())
		h.wg.Add(1)
		go func() {
			defer h.wg.Done()
			if tc != nil {
				_ = srv.ServeTLS(ln, "", "")
			} else {
				_ = srv.Serve(ln)
			}
		}()
	}
	return got, nil
}

func (h *httpServer) shutdown(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var errs []error
	for _, s := range h.srvs {
		if err := s.Shutdown(sctx); err != nil {
			s.Close()
			errs = append(errs, err)
		}
	}
	h.wg.Wait()
	h.srvs = nil
	return errors.Join(errs...)
}

// loadOrCreateCert loads the configured certificate or a self-signed one
// persisted under stateDir/tls/<name>.{crt,key} (generated on first use).
func loadOrCreateCert(cfg ServerConfig, stateDir string) (tls.Certificate, error) {
	if cfg.TLSCertFile != "" {
		c, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return c, contracts.Errf(contracts.ErrInvalid, "cannot load TLS certificate")
		}
		return c, nil
	}
	dir := filepath.Join(stateDir, "tls")
	crt, key := filepath.Join(dir, cfg.Name+".crt"), filepath.Join(dir, cfg.Name+".key")
	if c, err := tls.LoadX509KeyPair(crt, key); err == nil {
		return c, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, err
	}
	pk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "csd-" + cfg.Name, Organization: []string{"consoleserver"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(5, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, b := range cfg.Bind {
		if host, _, err := net.SplitHostPort(b); err == nil {
			if ip := net.ParseIP(host); ip != nil && !ip.IsUnspecified() {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &pk.PublicKey, pk)
	if err != nil {
		return tls.Certificate{}, err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(pk)
	if err != nil {
		return tls.Certificate{}, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})
	if err := os.WriteFile(key, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := os.WriteFile(crt, certPEM, 0o644); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}
