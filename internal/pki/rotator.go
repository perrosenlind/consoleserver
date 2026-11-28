package pki

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// RenewFunc submits a PEM CSR and returns the new certificate PEM and,
// optionally, the CA PEM (nil keeps the current ca.pem).
type RenewFunc func(ctx context.Context, csrPEM []byte) (certPEM, caPEM []byte, err error)

// CRLFetchFunc returns the current CRL (PEM or DER).
type CRLFetchFunc func(ctx context.Context) ([]byte, error)

// RotatorOptions configures a Rotator.
type RotatorOptions struct {
	StateDir  string
	Component string
	// Renew obtains a new certificate at 2/3 lifetime. nil disables
	// self-renewal (certificates are then only reloaded from disk).
	Renew RenewFunc
	// FetchCRL fetches the CRL remotely (container profile). When nil the
	// CRL is read from <stateDir>/pki/crl.pem.
	FetchCRL CRLFetchFunc
	// AgentURL (e.g. "https://127.0.0.1:7443"), when set, wires Renew and
	// FetchCRL (if nil) to the agent's /agent/v1/pki endpoints over this
	// rotator's own mTLS client.
	AgentURL string
	Interval time.Duration // reload/renew check period; default 1m
	Logger   *slog.Logger
	Now      func() time.Time // for renewal decisions; default time.Now
}

type tlsState struct {
	cert    *tls.Certificate
	leaf    *x509.Certificate
	ca      *x509.Certificate
	roots   *x509.CertPool
	revoked map[string]struct{}
}

// Rotator holds a component's current certificate, CA and revocation list,
// reloads them from disk, renews before expiry and supplies tls.Configs that
// always use the current material, so rotation needs no restart.
//
// Revocation policy: revocation is enforced from the last successfully
// loaded, CA-signed CRL. A missing CRL means no known revocations, and a
// stale CRL (past NextUpdate) is still enforced and logged; a CRL that fails
// to load never clears an already loaded one (fail open on availability,
// never forget a revocation).
type Rotator struct {
	opts RotatorOptions
	log  *slog.Logger
	st   atomic.Pointer[tlsState]
	mu   sync.Mutex // serialises Reload/Renew

	// agentClient is the client built for AgentURL; its idle connections
	// are dropped after renewal so new requests handshake with the new cert.
	agentClient *http.Client
}

// NewRotator loads the component's certificate and returns a Rotator. It
// fails if no valid certificate is present.
func NewRotator(opts RotatorOptions) (*Rotator, error) {
	if err := checkComponent(opts.Component); err != nil {
		return nil, err
	}
	if opts.Interval <= 0 {
		opts.Interval = time.Minute
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	r := &Rotator{opts: opts, log: opts.Logger}
	if r.log == nil {
		r.log = slog.Default()
	}
	r.log = r.log.With(slog.String("pki_component", opts.Component))
	// The initial load uses only local files: a remote CRL fetch needs this
	// rotator's own client, which needs loaded state first.
	r.mu.Lock()
	err := r.reloadLocked(context.Background(), false)
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if opts.AgentURL != "" {
		c := r.HTTPClient(IdentityAgent)
		r.agentClient = c
		if r.opts.Renew == nil {
			r.opts.Renew = RemoteRenewer(c, opts.AgentURL)
		}
		if r.opts.FetchCRL == nil {
			r.opts.FetchCRL = RemoteCRL(c, opts.AgentURL)
		}
	}
	if r.opts.FetchCRL != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := r.Reload(ctx); err != nil {
			r.log.Warn("pki: initial remote CRL load failed", slog.Any("err", err))
		}
		cancel()
	}
	return r, nil
}

// HTTPClient returns an HTTP client that authenticates with this rotator's
// current certificate and requires the server identity serverID.
func (r *Rotator) HTTPClient(serverID string) *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig:     r.ClientTLSConfig(serverID),
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 4,
			IdleConnTimeout:     90 * time.Second,
		},
	}
}

// Component returns the rotator's own identity.
func (r *Rotator) Component() string { return r.opts.Component }

// Leaf returns the current certificate.
func (r *Rotator) Leaf() *x509.Certificate { return r.st.Load().leaf }

// Certificate returns the current TLS certificate.
func (r *Rotator) Certificate() *tls.Certificate { return r.st.Load().cert }

// Roots returns the current CA pool.
func (r *Rotator) Roots() *x509.CertPool { return r.st.Load().roots }

// IsRevoked reports whether serial is in the loaded CRL.
func (r *Rotator) IsRevoked(serial *big.Int) bool {
	_, ok := r.st.Load().revoked[SerialString(serial)]
	return ok
}

func (r *Rotator) dir() string { return ComponentDir(r.opts.StateDir, r.opts.Component) }

// loadPair reads and validates cert.pem/key.pem/ca.pem from disk.
func (r *Rotator) loadPair() (*tls.Certificate, *x509.Certificate, *x509.Certificate, error) {
	dir := r.dir()
	certPEM, err := os.ReadFile(filepath.Join(dir, CertFile))
	if err != nil {
		return nil, nil, nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, KeyFile))
	if err != nil {
		return nil, nil, nil, err
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, CAFile))
	if err != nil {
		return nil, nil, nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("pki: load key pair: %w", err)
	}
	ca, err := ParseCertPEM(caPEM)
	if err != nil {
		return nil, nil, nil, err
	}
	leaf := pair.Leaf
	if id, ok := IdentityFromCert(leaf); !ok || id != r.opts.Component {
		return nil, nil, nil, fmt.Errorf("pki: %s/%s has identity %q, want %q", dir, CertFile, id, r.opts.Component)
	}
	if err := leaf.CheckSignatureFrom(ca); err != nil {
		return nil, nil, nil, fmt.Errorf("pki: certificate not signed by ca.pem: %w", err)
	}
	return &pair, leaf, ca, nil
}

// Reload re-reads certificate, key, CA and CRL. On any error the previous
// material stays in use.
func (r *Rotator) Reload(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reloadLocked(ctx, true)
}

func (r *Rotator) reloadLocked(ctx context.Context, remote bool) error {
	pair, leaf, ca, err := r.loadPair()
	if err != nil {
		return err
	}
	old := r.st.Load()
	ns := &tlsState{cert: pair, leaf: leaf, ca: ca, roots: x509.NewCertPool()}
	ns.roots.AddCert(ca)
	if old != nil && old.ca.Equal(ca) {
		ns.revoked = old.revoked
	}
	if rev, err := r.loadCRL(ctx, ca, remote); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.log.Warn("pki: CRL not loaded; keeping previous revocations", slog.Any("err", err))
		}
	} else {
		ns.revoked = rev
	}
	if old == nil || !bytes.Equal(old.leaf.Raw, leaf.Raw) {
		r.log.Info("pki: certificate loaded", slog.String("serial", SerialString(leaf.SerialNumber)), slog.Time("not_after", leaf.NotAfter))
	}
	r.st.Store(ns)
	return nil
}

func (r *Rotator) loadCRL(ctx context.Context, ca *x509.Certificate, remote bool) (map[string]struct{}, error) {
	var data []byte
	var err error
	if remote && r.opts.FetchCRL != nil {
		data, err = r.opts.FetchCRL(ctx)
	} else {
		data, err = os.ReadFile(CRLPath(r.opts.StateDir))
	}
	if err != nil {
		return nil, err
	}
	rl, err := ParseCRL(data, ca)
	if err != nil {
		return nil, err
	}
	if !rl.NextUpdate.IsZero() && r.opts.Now().After(rl.NextUpdate) {
		r.log.Warn("pki: CRL is stale; enforcing it anyway", slog.Time("next_update", rl.NextUpdate))
	}
	rev := make(map[string]struct{}, len(rl.RevokedCertificateEntries))
	for _, e := range rl.RevokedCertificateEntries {
		rev[SerialString(e.SerialNumber)] = struct{}{}
	}
	return rev, nil
}

// NeedsRenewal reports whether the current certificate is past 2/3 lifetime.
func (r *Rotator) NeedsRenewal() bool { return NeedsRenewal(r.Leaf(), r.opts.Now()) }

// RenewIfNeeded renews the certificate when it is past 2/3 of its lifetime.
// It reports whether a renewal happened.
func (r *Rotator) RenewIfNeeded(ctx context.Context) (bool, error) {
	if r.opts.Renew == nil || !r.NeedsRenewal() {
		return false, nil
	}
	return true, r.Renew(ctx)
}

// Renew obtains a new certificate unconditionally using a fresh key, writes
// it to disk and swaps it in.
func (r *Rotator) Renew(ctx context.Context) error {
	if r.opts.Renew == nil {
		return errors.New("pki: no renew function configured")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	csrPEM, err := NewCSR(r.opts.Component, key)
	if err != nil {
		return err
	}
	certPEM, caPEM, err := r.opts.Renew(ctx, csrPEM)
	if err != nil {
		return fmt.Errorf("pki: renew: %w", err)
	}
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return err
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return errors.New("pki: renewed certificate does not match the CSR key")
	}
	if id, ok := IdentityFromCert(cert); !ok || id != r.opts.Component {
		return fmt.Errorf("pki: renewed certificate has identity %q", id)
	}
	ca := r.st.Load().ca
	if caPEM != nil {
		if ca, err = ParseCertPEM(caPEM); err != nil {
			return err
		}
	}
	if err := cert.CheckSignatureFrom(ca); err != nil {
		return fmt.Errorf("pki: renewed certificate not signed by CA: %w", err)
	}
	keyPEM, err := encodeKey(key)
	if err != nil {
		return err
	}
	if err := WriteComponent(r.opts.StateDir, &Issued{Component: r.opts.Component, CertPEM: certPEM, KeyPEM: keyPEM, CAPEM: caPEM}); err != nil {
		return err
	}
	err = r.reloadLocked(ctx, true)
	if r.agentClient != nil {
		r.agentClient.CloseIdleConnections()
	}
	return err
}

// Run reloads and renews every Interval until ctx is done.
func (r *Rotator) Run(ctx context.Context) {
	t := time.NewTicker(r.opts.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if err := r.Reload(ctx); err != nil {
			r.log.Warn("pki: reload failed; keeping current certificate", slog.Any("err", err))
		}
		if _, err := r.RenewIfNeeded(ctx); err != nil {
			r.log.Error("pki: renewal failed", slog.Any("err", err))
		}
	}
}

// NewCSR builds a PEM CSR for component signed by key.
func NewCSR(component string, key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: component},
		URIs:    []*url.URL{SPIFFEID(component)},
	}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// LocalRenewer renews directly against an in-process CA (used by the agent,
// which hosts the CA, for its own certificate).
func LocalRenewer(ca *CA, opts IssueOptions) RenewFunc {
	return func(_ context.Context, csrPEM []byte) ([]byte, []byte, error) {
		csr, err := ParseCSR(csrPEM)
		if err != nil {
			return nil, nil, err
		}
		id, err := csrIdentity(csr)
		if err != nil {
			return nil, nil, err
		}
		iss, err := ca.SignCSR(csr, id, opts)
		if err != nil {
			return nil, nil, err
		}
		return iss.CertPEM, iss.CAPEM, nil
	}
}

// ParseCSR parses a PEM CSR and verifies its self-signature.
func ParseCSR(data []byte) (*x509.CertificateRequest, error) {
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE REQUEST" {
		return nil, errors.New("pki: no CERTIFICATE REQUEST PEM block")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("pki: CSR signature: %w", err)
	}
	return csr, nil
}

// csrIdentity returns the single identity a CSR names via CN and/or URI
// SANs; it errors if they disagree or name nothing.
func csrIdentity(csr *x509.CertificateRequest) (string, error) {
	id := csr.Subject.CommonName
	for _, u := range csr.URIs {
		name, ok := IdentityFromCert(&x509.Certificate{URIs: []*url.URL{u}})
		if !ok {
			return "", fmt.Errorf("pki: CSR has foreign URI SAN %q", u)
		}
		if id != "" && id != name {
			return "", fmt.Errorf("pki: CSR names conflicting identities %q and %q", id, name)
		}
		id = name
	}
	if err := checkComponent(id); err != nil {
		return "", err
	}
	return id, nil
}
