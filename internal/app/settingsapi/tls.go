package settingsapi

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/restx"
)

// MaxPEMSize bounds each uploaded PEM part.
const MaxPEMSize = 64 << 10

// maxUploadBody bounds the whole multipart body (two parts plus framing).
const maxUploadBody = 2*MaxPEMSize + 16<<10

// SecretKindTLSKey is the vault kind used for uploaded private keys.
const SecretKindTLSKey = "tls_private_key"

// CertificateInfo describes an uploaded certificate (never the key).
type CertificateInfo struct {
	Subject           string    `json:"subject"`
	Issuer            string    `json:"issuer,omitempty"`
	SANs              []string  `json:"sans"`
	NotBefore         time.Time `json:"not_before,omitzero"`
	NotAfter          time.Time `json:"not_after"`
	FingerprintSHA256 string    `json:"fingerprint_sha256"`
}

// uploadResp is the POST /settings/tls/upload response: UploadedTLS plus the
// certificate fields flattened to the top level (the web UI's CertInfo:
// subject, issuer, sans, not_before, not_after, fingerprint).
type uploadResp struct {
	UploadedTLS
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer,omitempty"`
	SANs        []string  `json:"sans"`
	NotBefore   time.Time `json:"not_before,omitzero"`
	NotAfter    time.Time `json:"not_after"`
	Fingerprint string    `json:"fingerprint"`
}

// UploadedTLS is the response of POST /settings/tls/upload and the value
// persisted under KeyTLSUpload for the integrator.
type UploadedTLS struct {
	Certificate CertificateInfo `json:"certificate"`
	KeySecretID string          `json:"key_secret_id"`
	CertFile    string          `json:"cert_file"`
}

func (h *Handler) uploadTLS(w http.ResponseWriter, r *http.Request) {
	if !h.allow(w, r, "certificates.upload", "certificates") {
		return
	}
	if h.d.Secrets == nil {
		unavailable(w, "vault", "no secret store configured")
		return
	}
	if h.d.TLSDir == "" {
		unavailable(w, "tls_dir", "no certificate directory configured")
		return
	}
	certPEM, keyPEM, cerr := readPEMParts(w, r)
	defer clear(keyPEM)
	if cerr != nil {
		restx.WriteError(w, cerr)
		return
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		restx.WriteError(w, restx.Invalid("cert and key do not form a valid PEM key pair"))
		return
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		restx.WriteError(w, restx.InvalidField("cert", "unparseable certificate"))
		return
	}
	if !h.d.Now().Before(leaf.NotAfter) {
		restx.WriteError(w, restx.InvalidField("cert", "certificate has expired"))
		return
	}
	sum := sha256.Sum256(leaf.Raw)
	fp := hex.EncodeToString(sum[:])
	info := CertificateInfo{Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(), SANs: sans(leaf),
		NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(), FingerprintSHA256: fp}

	h.tmu.Lock()
	defer h.tmu.Unlock()
	ctx := r.Context()
	id, err := h.d.Secrets.PutSecret(ctx, "tls-key-"+fp[:16], SecretKindTLSKey, keyPEM)
	if err != nil {
		h.log.Warn("storing TLS key in vault failed", "err", err)
		unavailable(w, "vault", "storing the private key failed")
		return
	}
	path := filepath.Join(h.d.TLSDir, "uploaded-"+fp[:16]+".crt")
	if err := writeFileAtomic(path, certPEM, 0o644); err != nil {
		h.log.Error("writing certificate failed", "err", err)
		restx.WriteError(w, err)
		return
	}
	out := UploadedTLS{Certificate: info, KeySecretID: id, CertFile: path}
	if err := h.d.DB.Settings().Set(ctx, KeyTLSUpload, out); err != nil {
		restx.WriteError(w, err)
		return
	}
	h.log.Info("TLS certificate uploaded", "fingerprint_sha256", fp, "not_after", info.NotAfter)
	restx.WriteJSON(w, http.StatusOK, uploadResp{UploadedTLS: out, Subject: info.Subject, Issuer: info.Issuer, SANs: info.SANs,
		NotBefore: info.NotBefore, NotAfter: info.NotAfter, Fingerprint: fp})
}

// readPEMParts reads exactly the multipart fields cert and key, each at
// most MaxPEMSize. The returned key buffer is owned by the caller.
func readPEMParts(w http.ResponseWriter, r *http.Request) (certPEM, keyPEM []byte, _ error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" {
		return nil, nil, restx.Invalid("Content-Type must be multipart/form-data")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBody)
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, nil, restx.Invalid("malformed multipart body")
	}
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, keyPEM, restx.Invalid("malformed multipart body")
		}
		name := part.FormName()
		var dst *[]byte
		switch name {
		case "cert":
			dst = &certPEM
		case "key":
			dst = &keyPEM
		default:
			_ = part.Close()
			return nil, keyPEM, restx.InvalidField(name, "unknown field; expected cert and key")
		}
		if *dst != nil {
			_ = part.Close()
			return nil, keyPEM, restx.InvalidField(name, "given twice")
		}
		b, err := io.ReadAll(io.LimitReader(part, MaxPEMSize+1))
		_ = part.Close()
		*dst = b
		if err != nil {
			return nil, keyPEM, restx.Invalid("malformed multipart body")
		}
		if len(b) > MaxPEMSize {
			return nil, keyPEM, restx.InvalidField(name, "larger than 64 KiB")
		}
	}
	if len(certPEM) == 0 {
		return nil, keyPEM, restx.InvalidField("cert", "required")
	}
	if len(keyPEM) == 0 {
		return nil, keyPEM, restx.InvalidField("key", "required")
	}
	return certPEM, keyPEM, nil
}

func sans(c *x509.Certificate) []string {
	out := make([]string, 0, len(c.DNSNames)+len(c.IPAddresses))
	out = append(out, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	return out
}

// writeFileAtomic writes b to path via a temp file and rename.
func writeFileAtomic(path string, b []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(b)
	cerr := f.Close()
	if err := errors.Join(werr, cerr, os.Chmod(tmp, perm)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
