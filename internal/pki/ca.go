package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// ErrCAExists is returned by InitCA when a CA is already present.
var ErrCAExists = errors.New("pki: CA already initialised")

// ErrNotFound is returned when a serial or component is not in the index.
var ErrNotFound = errors.New("pki: not found")

const (
	caCertFile  = "ca.pem"
	caKeyFile   = "ca.key"
	indexFile   = "index.json"
	indexPrune  = 24 * time.Hour // expired records older than this are dropped
	maxIndexLen = 100000         // hard bound on index records
)

// Record is one issued certificate in the CA index.
type Record struct {
	Serial    string     `json:"serial"`
	Component string     `json:"component"`
	NotBefore time.Time  `json:"not_before"`
	NotAfter  time.Time  `json:"not_after"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// Status returns "revoked", "expired" or "valid" at now.
func (r Record) Status(now time.Time) string {
	switch {
	case r.RevokedAt != nil:
		return "revoked"
	case now.After(r.NotAfter):
		return "expired"
	}
	return "valid"
}

type index struct {
	CRLNumber int64    `json:"crl_number"`
	Certs     []Record `json:"certs"`
}

// CAOptions configures InitCA.
type CAOptions struct {
	CommonName string        // default "csd internal CA"
	Lifetime   time.Duration // default DefaultCALifetime
}

// IssueOptions configures a component certificate.
type IssueOptions struct {
	Lifetime    time.Duration // default DefaultCertLifetime
	NotBefore   time.Time     // default now - NotBeforeSkew (48 h, ADR-017)
	DNSNames    []string      // optional extra SANs
	IPAddresses []net.IP      // optional extra SANs
}

// Issued is a newly issued certificate with its key.
type Issued struct {
	Component string
	Serial    string
	NotAfter  time.Time
	CertPEM   []byte
	KeyPEM    []byte // nil when issued from a CSR
	CAPEM     []byte
}

// CA is the internal certificate authority. Methods are safe for concurrent
// use within one process; concurrent processes (agent and csdctl) are
// serialised only by atomic file replacement, so index updates from two
// processes at the same instant can lose a record.
type CA struct {
	stateDir string
	now      func() time.Time

	mu      sync.Mutex
	cert    *x509.Certificate
	certPEM []byte
	key     *ecdsa.PrivateKey
}

// InitCA creates a new CA under <stateDir>/pki/ca. It fails with ErrCAExists
// when one already exists.
func InitCA(stateDir string, opts CAOptions) (*CA, error) {
	dir := CADir(stateDir)
	if _, err := os.Stat(filepath.Join(dir, caCertFile)); err == nil {
		return nil, ErrCAExists
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(Dir(stateDir), 0o755); err != nil {
		return nil, err
	}
	if opts.CommonName == "" {
		opts.CommonName = "csd internal CA"
	}
	if opts.Lifetime <= 0 {
		opts.Lifetime = DefaultCALifetime
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: opts.CommonName, Organization: []string{"csd"}},
		NotBefore:             now.Add(-NotBeforeSkew),
		NotAfter:              now.Add(opts.Lifetime),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyPEM, err := encodeKey(key)
	if err != nil {
		return nil, err
	}
	if err := writeAtomic(filepath.Join(dir, caKeyFile), keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := writeAtomic(filepath.Join(dir, caCertFile), encodeCert(der), 0o644); err != nil {
		return nil, err
	}
	ca, err := LoadCA(stateDir)
	if err != nil {
		return nil, err
	}
	if _, err := ca.WriteCRL(); err != nil {
		return nil, err
	}
	return ca, nil
}

// LoadCA opens an existing CA.
func LoadCA(stateDir string) (*CA, error) {
	dir := CADir(stateDir)
	certPEM, err := os.ReadFile(filepath.Join(dir, caCertFile))
	if err != nil {
		return nil, fmt.Errorf("pki: load CA: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, caKeyFile))
	if err != nil {
		return nil, fmt.Errorf("pki: load CA key: %w", err)
	}
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	key, err := parseKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	if !key.PublicKey.Equal(cert.PublicKey) {
		return nil, errors.New("pki: CA key does not match CA certificate")
	}
	if !cert.IsCA {
		return nil, errors.New("pki: ca.pem is not a CA certificate")
	}
	return &CA{stateDir: stateDir, now: func() time.Time { return time.Now().UTC() }, cert: cert, certPEM: certPEM, key: key}, nil
}

// Certificate returns the CA certificate.
func (ca *CA) Certificate() *x509.Certificate { return ca.cert }

// CertPEM returns the PEM-encoded CA certificate.
func (ca *CA) CertPEM() []byte { return slices.Clone(ca.certPEM) }

func randomSerial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n, nil
}

// Issue generates a key pair and certificate for component.
func (ca *CA) Issue(component string, opts IssueOptions) (*Issued, error) {
	if err := checkComponent(component); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	iss, err := ca.sign(component, &key.PublicKey, opts)
	if err != nil {
		return nil, err
	}
	if iss.KeyPEM, err = encodeKey(key); err != nil {
		return nil, err
	}
	return iss, nil
}

// SignCSR issues a certificate for component using the CSR's public key.
// The CSR's signature is checked; its subject and SANs are ignored, the
// certificate always names component. Callers authorising renewals must check
// the requester's identity themselves (see RenewHandler).
func (ca *CA) SignCSR(csr *x509.CertificateRequest, component string, opts IssueOptions) (*Issued, error) {
	if err := checkComponent(component); err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("pki: CSR signature: %w", err)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, errors.New("pki: CSR key must be ECDSA P-256")
	}
	return ca.sign(component, pub, opts)
}

func (ca *CA) sign(component string, pub *ecdsa.PublicKey, opts IssueOptions) (*Issued, error) {
	if opts.Lifetime <= 0 {
		opts.Lifetime = DefaultCertLifetime
	}
	// The validity end is computed from now, not from the back-dated
	// NotBefore, so the skew does not shorten the usable lifetime.
	notAfter := opts.NotBefore.Add(opts.Lifetime).UTC()
	if opts.NotBefore.IsZero() {
		now := ca.now()
		opts.NotBefore = now.Add(-NotBeforeSkew)
		notAfter = now.Add(opts.Lifetime).UTC()
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	if notAfter.After(ca.cert.NotAfter) {
		notAfter = ca.cert.NotAfter
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: component, Organization: []string{"csd"}},
		NotBefore:             opts.NotBefore.UTC(),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{SPIFFEID(component)},
		DNSNames:              opts.DNSNames,
		IPAddresses:           opts.IPAddresses,
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
	if err != nil {
		return nil, err
	}
	rec := Record{Serial: SerialString(serial), Component: component, NotBefore: tmpl.NotBefore, NotAfter: tmpl.NotAfter}
	if err := ca.updateIndex(func(ix *index) error {
		if len(ix.Certs) >= maxIndexLen {
			return errors.New("pki: certificate index full")
		}
		ix.Certs = append(ix.Certs, rec)
		return nil
	}); err != nil {
		return nil, err
	}
	return &Issued{Component: component, Serial: rec.Serial, NotAfter: rec.NotAfter, CertPEM: encodeCert(der), CAPEM: slices.Clone(ca.certPEM)}, nil
}

// IssueToDisk issues a certificate for component and writes it to
// <stateDir>/pki/<component>/.
func (ca *CA) IssueToDisk(component string, opts IssueOptions) (*Issued, error) {
	iss, err := ca.Issue(component, opts)
	if err != nil {
		return nil, err
	}
	return iss, WriteComponent(ca.stateDir, iss)
}

// WriteComponent writes cert.pem, key.pem (if present) and ca.pem for an
// issued certificate. The key is written before the certificate so a
// concurrent reader sees at worst an old cert with a new key, which fails
// to load and is retried (see Rotator).
func WriteComponent(stateDir string, iss *Issued) error {
	if err := checkComponent(iss.Component); err != nil {
		return err
	}
	dir := ComponentDir(stateDir, iss.Component)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	if iss.CAPEM != nil {
		if err := writeAtomic(filepath.Join(dir, CAFile), iss.CAPEM, 0o644); err != nil {
			return err
		}
	}
	if iss.KeyPEM != nil {
		if err := writeAtomic(filepath.Join(dir, KeyFile), iss.KeyPEM, 0o600); err != nil {
			return err
		}
	}
	return writeAtomic(filepath.Join(dir, CertFile), iss.CertPEM, 0o644)
}

func (ca *CA) indexPath() string { return filepath.Join(CADir(ca.stateDir), indexFile) }

func (ca *CA) readIndex() (*index, error) {
	data, err := os.ReadFile(ca.indexPath())
	if errors.Is(err, fs.ErrNotExist) {
		return &index{}, nil
	}
	if err != nil {
		return nil, err
	}
	var ix index
	if err := json.Unmarshal(data, &ix); err != nil {
		return nil, fmt.Errorf("pki: corrupt index: %w", err)
	}
	return &ix, nil
}

// updateIndex applies fn to the index and persists it. Caller holds ca.mu.
func (ca *CA) updateIndex(fn func(*index) error) error {
	ix, err := ca.readIndex()
	if err != nil {
		return err
	}
	if err := fn(ix); err != nil {
		return err
	}
	cutoff := ca.now().Add(-indexPrune)
	ix.Certs = slices.DeleteFunc(ix.Certs, func(r Record) bool { return r.NotAfter.Before(cutoff) })
	data, err := json.MarshalIndent(ix, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(ca.indexPath(), data, 0o600)
}

// List returns all index records (recently expired ones included).
func (ca *CA) List() ([]Record, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	ix, err := ca.readIndex()
	if err != nil {
		return nil, err
	}
	return ix.Certs, nil
}

// Revoke revokes a certificate by serial and rewrites the CRL.
func (ca *CA) Revoke(serial string) error {
	n, err := ParseSerial(serial)
	if err != nil {
		return err
	}
	want := SerialString(n)
	ca.mu.Lock()
	err = ca.updateIndex(func(ix *index) error {
		for i := range ix.Certs {
			if ix.Certs[i].Serial == want {
				if ix.Certs[i].RevokedAt == nil {
					t := ca.now()
					ix.Certs[i].RevokedAt = &t
				}
				return nil
			}
		}
		return fmt.Errorf("%w: serial %s", ErrNotFound, want)
	})
	ca.mu.Unlock()
	if err != nil {
		return err
	}
	_, err = ca.WriteCRL()
	return err
}

// RevokeComponent revokes every unexpired certificate of component and
// rewrites the CRL. It returns the number of certificates revoked.
func (ca *CA) RevokeComponent(component string) (int, error) {
	if err := checkComponent(component); err != nil {
		return 0, err
	}
	count := 0
	ca.mu.Lock()
	err := ca.updateIndex(func(ix *index) error {
		now := ca.now()
		found := false
		for i := range ix.Certs {
			r := &ix.Certs[i]
			if r.Component != component {
				continue
			}
			found = true
			if r.RevokedAt == nil && now.Before(r.NotAfter) {
				t := now
				r.RevokedAt = &t
				count++
			}
		}
		if !found {
			return fmt.Errorf("%w: component %s", ErrNotFound, component)
		}
		return nil
	})
	ca.mu.Unlock()
	if err != nil {
		return 0, err
	}
	_, err = ca.WriteCRL()
	return count, err
}

// RevokeTarget revokes by component name if target names a component in the
// index, otherwise by serial.
func (ca *CA) RevokeTarget(target string) (int, error) {
	recs, err := ca.List()
	if err != nil {
		return 0, err
	}
	for _, r := range recs {
		if r.Component == target {
			return ca.RevokeComponent(target)
		}
	}
	if err := ca.Revoke(target); err != nil {
		return 0, err
	}
	return 1, nil
}

// CRL builds a freshly signed CRL (PEM) of all revoked, unexpired
// certificates, incrementing the CRL number.
func (ca *CA) CRL() ([]byte, error) {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	var entries []x509.RevocationListEntry
	var number int64
	now := ca.now()
	err := ca.updateIndex(func(ix *index) error {
		ix.CRLNumber++
		number = ix.CRLNumber
		for _, r := range ix.Certs {
			if r.RevokedAt == nil || now.After(r.NotAfter) {
				continue
			}
			n, err := ParseSerial(r.Serial)
			if err != nil {
				return err
			}
			entries = append(entries, x509.RevocationListEntry{SerialNumber: n, RevocationTime: r.RevokedAt.UTC()})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:                    big.NewInt(number),
		ThisUpdate:                now.Add(-clockSkew),
		NextUpdate:                now.Add(DefaultCRLValidity),
		RevokedCertificateEntries: entries,
	}, ca.cert, ca.key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}), nil
}

// WriteCRL generates a CRL and writes it to <stateDir>/pki/crl.pem.
func (ca *CA) WriteCRL() ([]byte, error) {
	crl, err := ca.CRL()
	if err != nil {
		return nil, err
	}
	return crl, writeAtomic(CRLPath(ca.stateDir), crl, 0o644)
}

// CurrentCRL returns the on-disk CRL, regenerating it when it is missing,
// unparsable or past half of its validity.
func (ca *CA) CurrentCRL() ([]byte, error) {
	data, err := os.ReadFile(CRLPath(ca.stateDir))
	if err == nil {
		if rl, perr := ParseCRL(data, ca.cert); perr == nil && ca.now().Before(rl.ThisUpdate.Add(rl.NextUpdate.Sub(rl.ThisUpdate)/2)) {
			return data, nil
		}
	}
	return ca.WriteCRL()
}

// ParseCRL parses a PEM or DER CRL and verifies it was signed by ca.
func ParseCRL(data []byte, ca *x509.Certificate) (*x509.RevocationList, error) {
	if b, _ := pem.Decode(data); b != nil {
		if b.Type != "X509 CRL" {
			return nil, fmt.Errorf("pki: unexpected PEM type %q for CRL", b.Type)
		}
		data = b.Bytes
	}
	rl, err := x509.ParseRevocationList(data)
	if err != nil {
		return nil, err
	}
	if err := rl.CheckSignatureFrom(ca); err != nil {
		return nil, fmt.Errorf("pki: CRL signature: %w", err)
	}
	return rl, nil
}
