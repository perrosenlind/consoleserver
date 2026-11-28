// Package pki implements the internal PKI of ADR-005: an ECDSA P-256 CA,
// short-lived component certificates identified by CN=<component> and URI SAN
// spiffe://csd/<component>, CRL-based revocation, hot certificate rotation,
// mTLS configuration helpers and identity-based HTTP authorization.
//
// On-disk layout below <state_dir>/pki (docs/02-interfaces.md §1):
//
//	ca/ca.pem       CA certificate
//	ca/ca.key       CA private key (0600)
//	ca/index.json   issued-certificate index and CRL number (0600)
//	crl.pem         current CRL (0644, readable by all components)
//	<component>/cert.pem, key.pem (0600), ca.pem
package pki

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// Component identities (docs/02-interfaces.md §7).
const (
	IdentityAgent    = "agent"
	IdentityBroker   = "broker"
	IdentityApp      = "app"
	IdentityRecovery = "recovery"
	IdentityCSDCtl   = "csdctl"
)

// AllIdentities lists every known component identity.
var AllIdentities = []string{IdentityAgent, IdentityBroker, IdentityApp, IdentityRecovery, IdentityCSDCtl}

// Defaults.
const (
	DefaultCertLifetime = 30 * 24 * time.Hour
	DefaultCALifetime   = 10 * 365 * 24 * time.Hour
	DefaultCRLValidity  = 7 * 24 * time.Hour
	clockSkew           = 5 * time.Minute // CRL ThisUpdate back-dating
	// NotBeforeSkew back-dates every certificate (CA and components) so a
	// clock running up to 48 h behind still accepts it (ADR-017).
	NotBeforeSkew     = 48 * time.Hour
	spiffeScheme      = "spiffe"
	spiffeTrustDomain = "csd"
)

// File names.
const (
	CertFile = "cert.pem"
	KeyFile  = "key.pem"
	CAFile   = "ca.pem"
	CRLFile  = "crl.pem"
)

var componentRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// ValidComponent reports whether name is a syntactically valid identity.
// "ca" is reserved for the CA directory.
func ValidComponent(name string) bool { return componentRE.MatchString(name) && name != "ca" }

func checkComponent(name string) error {
	if !ValidComponent(name) {
		return fmt.Errorf("pki: invalid component name %q (want [a-z][a-z0-9-]*, not \"ca\")", name)
	}
	return nil
}

// Dir returns <stateDir>/pki.
func Dir(stateDir string) string { return filepath.Join(stateDir, "pki") }

// CADir returns <stateDir>/pki/ca.
func CADir(stateDir string) string { return filepath.Join(Dir(stateDir), "ca") }

// ComponentDir returns <stateDir>/pki/<component>.
func ComponentDir(stateDir, component string) string { return filepath.Join(Dir(stateDir), component) }

// CRLPath returns <stateDir>/pki/crl.pem.
func CRLPath(stateDir string) string { return filepath.Join(Dir(stateDir), CRLFile) }

// SPIFFEID returns the URI SAN for a component.
func SPIFFEID(component string) *url.URL {
	return &url.URL{Scheme: spiffeScheme, Host: spiffeTrustDomain, Path: "/" + component}
}

// IdentityFromCert extracts the component identity from the certificate's
// spiffe://csd/<component> URI SAN.
func IdentityFromCert(c *x509.Certificate) (string, bool) {
	if c == nil {
		return "", false
	}
	id := ""
	for _, u := range c.URIs {
		if u.Scheme != spiffeScheme || u.Host != spiffeTrustDomain {
			continue
		}
		name := u.Path[min(1, len(u.Path)):]
		if !ValidComponent(name) || u.Path != "/"+name || (id != "" && id != name) {
			return "", false
		}
		id = name
	}
	return id, id != ""
}

// NeedsRenewal reports whether now is at or past 2/3 of the certificate's
// lifetime.
func NeedsRenewal(c *x509.Certificate, now time.Time) bool {
	life := c.NotAfter.Sub(c.NotBefore)
	return !now.Before(c.NotBefore.Add(life * 2 / 3))
}

// SerialString formats a serial number canonically: lowercase hex,
// zero-padded to 32 digits.
func SerialString(n *big.Int) string { return fmt.Sprintf("%032x", n) }

// ParseSerial parses a serial in canonical (or unpadded, optionally
// colon-separated) hex.
func ParseSerial(s string) (*big.Int, error) {
	clean := make([]byte, 0, len(s))
	for i := range len(s) {
		if s[i] != ':' {
			clean = append(clean, s[i])
		}
	}
	n, ok := new(big.Int).SetString(string(clean), 16)
	if !ok || n.Sign() <= 0 {
		return nil, fmt.Errorf("pki: invalid serial %q", s)
	}
	return n, nil
}

func encodeCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func encodeKey(k *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseCertPEM parses the first CERTIFICATE block in data.
func ParseCertPEM(data []byte) (*x509.Certificate, error) {
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return nil, errors.New("pki: no CERTIFICATE PEM block")
		}
		if b.Type == "CERTIFICATE" {
			return x509.ParseCertificate(b.Bytes)
		}
	}
}

func parseKeyPEM(data []byte) (*ecdsa.PrivateKey, error) {
	b, _ := pem.Decode(data)
	if b == nil {
		return nil, errors.New("pki: no key PEM block")
	}
	var k any
	var err error
	switch b.Type {
	case "PRIVATE KEY":
		k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(b.Bytes)
	default:
		return nil, fmt.Errorf("pki: unexpected key PEM type %q", b.Type)
	}
	if err != nil {
		return nil, err
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("pki: key is not ECDSA")
	}
	return ek, nil
}

// writeAtomic writes data to path via a temp file and rename so readers never
// see a partially written file.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after successful rename
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
