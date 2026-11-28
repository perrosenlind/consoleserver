package pki

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"
)

// ServerTLSConfig returns a TLS 1.3 server config that presents the current
// certificate, requires and verifies a client certificate from the internal
// CA, rejects revoked certificates and, when allowed is non-empty, only
// accepts the listed identities at the handshake. Finer-grained per-path
// authorization is done by Authorize.
//
// Session tickets are disabled so every connection runs full verification
// (resumed sessions would skip VerifyPeerCertificate).
func (r *Rotator) ServerTLSConfig(allowed ...string) *tls.Config {
	allowed = slices.Clone(allowed)
	build := func() *tls.Config {
		st := r.st.Load()
		return &tls.Config{
			MinVersion:             tls.VersionTLS13,
			SessionTicketsDisabled: true,
			Certificates:           []tls.Certificate{*st.cert},
			ClientAuth:             tls.RequireAndVerifyClientCert,
			ClientCAs:              st.roots,
			VerifyPeerCertificate: func(_ [][]byte, chains [][]*x509.Certificate) error {
				if len(chains) == 0 || len(chains[0]) == 0 {
					return errors.New("pki: no verified client chain")
				}
				return r.checkPeer(chains[0][0], allowed)
			},
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
					return errors.New("pki: no verified client chain")
				}
				return r.checkPeer(cs.VerifiedChains[0][0], allowed)
			},
		}
	}
	base := build()
	base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) { return build(), nil }
	return base
}

// ClientTLSConfig returns a TLS 1.3 client config presenting the current
// certificate and verifying that the server holds a valid, unrevoked
// certificate from the internal CA with identity serverIdentity. Hostnames
// and IP SANs are not checked: the SPIFFE identity is the server's name.
func (r *Rotator) ClientTLSConfig(serverIdentity string) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return r.st.Load().cert, nil
		},
		// Standard hostname verification is replaced by identity
		// verification in VerifyPeerCertificate below.
		InsecureSkipVerify: true, //nolint:gosec // full chain verification done in VerifyPeerCertificate
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			return r.verifyServer(raw, serverIdentity)
		},
	}
}

func (r *Rotator) verifyServer(raw [][]byte, want string) error {
	if len(raw) == 0 {
		return errors.New("pki: server presented no certificate")
	}
	certs := make([]*x509.Certificate, len(raw))
	for i, b := range raw {
		c, err := x509.ParseCertificate(b)
		if err != nil {
			return fmt.Errorf("pki: server certificate: %w", err)
		}
		certs[i] = c
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	if _, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         r.st.Load().roots,
		Intermediates: inter,
		CurrentTime:   time.Now(),
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("pki: server certificate: %w", err)
	}
	return r.checkPeer(certs[0], []string{want})
}

// checkPeer enforces revocation and identity on a verified leaf.
func (r *Rotator) checkPeer(leaf *x509.Certificate, allowed []string) error {
	if r.IsRevoked(leaf.SerialNumber) {
		return fmt.Errorf("pki: certificate %s is revoked", SerialString(leaf.SerialNumber))
	}
	id, ok := IdentityFromCert(leaf)
	if !ok {
		return errors.New("pki: peer certificate has no csd identity")
	}
	if len(allowed) > 0 && !slices.Contains(allowed, id) {
		return fmt.Errorf("pki: peer identity %q not allowed", id)
	}
	return nil
}
