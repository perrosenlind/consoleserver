package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// SPIFFE URI SAN prefix for component identities (docs/02-interfaces.md §7).
const spiffePrefix = "spiffe://csd/"

// clientTLS builds the mTLS client config for talking to an internal
// component. It presents the app certificate from pkiDir (cert.pem,
// key.pem) and verifies the server chain against ca.pem plus its identity
// via the URI SAN spiffe://csd/<expect>, so it works with loopback IPs that
// are not in the server's SANs. Until internal/pki lands, this is the
// minimal loader.
func clientTLS(pkiDir, expect string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(filepath.Join(pkiDir, "cert.pem"), filepath.Join(pkiDir, "key.pem"))
	if err != nil {
		return nil, fmt.Errorf("load app certificate from %s: %w", pkiDir, err)
	}
	caPEM, err := os.ReadFile(filepath.Join(pkiDir, "ca.pem"))
	if err != nil {
		return nil, fmt.Errorf("load CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("ca.pem contains no certificates")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		// Hostname verification is replaced by identity verification below.
		InsecureSkipVerify: true, //nolint:gosec // chain + SPIFFE ID verified in VerifyConnection
		VerifyConnection:   verifyPeer(pool, expect),
	}, nil
}

func verifyPeer(pool *x509.CertPool, expect string) func(tls.ConnectionState) error {
	want := spiffePrefix + expect
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("mtls: peer presented no certificate")
		}
		inter := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		leaf := cs.PeerCertificates[0]
		if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			return fmt.Errorf("mtls: verify peer chain: %w", err)
		}
		for _, u := range leaf.URIs {
			if u.String() == want {
				return nil
			}
		}
		return fmt.Errorf("mtls: peer identity is not %s", want)
	}
}
