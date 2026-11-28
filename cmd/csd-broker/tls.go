package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// pkiPaths are the component credentials (docs/02-interfaces.md §1).
type pkiPaths struct{ cert, key, ca string }

func brokerPKI(stateDir string) pkiPaths {
	d := filepath.Join(stateDir, "pki", "broker")
	return pkiPaths{cert: filepath.Join(d, "cert.pem"), key: filepath.Join(d, "key.pem"), ca: filepath.Join(d, "ca.pem")}
}

func (p pkiPaths) pool() (*x509.CertPool, error) {
	pem, err := os.ReadFile(p.ca)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificates in %s", p.ca)
	}
	return pool, nil
}

// loadCert re-reads the key pair on every handshake so renewed certificates
// (ADR-005, renewal at 2/3 lifetime) are picked up without a restart.
func (p pkiPaths) loadCert() (*tls.Certificate, error) {
	c, err := tls.LoadX509KeyPair(p.cert, p.key)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// identity returns the component identity of a peer certificate: the
// spiffe://csd/<name> URI SAN if present, else the CN.
func identity(c *x509.Certificate) string {
	for _, u := range c.URIs {
		if u.Scheme == "spiffe" && u.Host == "csd" && len(u.Path) > 1 {
			return u.Path[1:]
		}
	}
	return c.Subject.CommonName
}

// serverTLS requires client certificates signed by the internal CA.
func serverTLS(p pkiPaths) (*tls.Config, error) {
	pool, err := p.pool()
	if err != nil {
		return nil, err
	}
	if _, err := p.loadCert(); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:     tls.VersionTLS13,
		ClientAuth:     tls.RequireAndVerifyClientCert,
		ClientCAs:      pool,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return p.loadCert() },
	}, nil
}

// clientTLS verifies the server chain against the internal CA and its
// component identity (want), independent of the dialled host name.
func clientTLS(p pkiPaths, want string) (*tls.Config, error) {
	pool, err := p.pool()
	if err != nil {
		return nil, err
	}
	if _, err := p.loadCert(); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion:           tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return p.loadCert() },
		// Host name verification is replaced by CA + identity verification below.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no peer certificate")
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			leaf := cs.PeerCertificates[0]
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
				return err
			}
			if id := identity(leaf); id != want {
				return fmt.Errorf("peer identity %q, want %q", id, want)
			}
			return nil
		},
	}, nil
}

// appOnly authorizes requests whose verified client certificate is "app"
// (docs/02-interfaces.md §7: app → broker everything under /broker/v1).
func appOnly(r *http.Request) error {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return contracts.Errf(contracts.ErrForbidden, "client certificate required")
	}
	if id := identity(r.TLS.VerifiedChains[0][0]); id != "app" {
		return contracts.Errf(contracts.ErrForbidden, "identity "+id+" may not call the broker")
	}
	return nil
}
