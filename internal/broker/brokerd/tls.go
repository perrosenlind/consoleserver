package brokerd

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/pki"
)

// tlsMaterial is the broker's TLS state.
type tlsMaterial struct {
	server, agent *tls.Config
	rot           *pki.Rotator // nil in manual / insecure mode
}

// Matrix is the broker authorization matrix: app may call everything under
// /broker/v1; the broker's own identity may read /broker/v1/health (for
// --healthcheck).
func Matrix() pki.Matrix {
	return append(pki.BrokerMatrix(), pki.Rule{Prefix: "/broker/v1/health", Identities: []string{pki.IdentityApp, pki.IdentityBroker}})
}

// authorizer enforces m on verified client certificates.
func authorizer(m pki.Matrix) func(*http.Request) error {
	return func(r *http.Request) error {
		id, ok := pki.IdentityFromRequest(r)
		if !ok {
			return contracts.Errf(contracts.ErrForbidden, "client certificate identity required")
		}
		if !m.Allowed(r.URL.Path, id) {
			e := contracts.Errf(contracts.ErrForbidden, "identity "+id+" may not access "+r.URL.Path)
			e.Details = map[string]any{"identity": id}
			return e
		}
		return nil
	}
}

func setupTLS(s *Settings, log *slog.Logger) (*tlsMaterial, error) {
	if s.InsecureDev {
		return &tlsMaterial{}, nil
	}
	if s.ManualTLS() {
		return manualTLS(s.TLSCert, s.TLSKey, s.TLSCA)
	}
	rot, err := pki.NewRotator(pki.RotatorOptions{StateDir: s.StateDir, Component: pki.IdentityBroker,
		AgentURL: s.AgentURL, Logger: log.With("sub", "pki")})
	if err != nil {
		return nil, fmt.Errorf("broker certificate: %w (issue with: csdctl pki issue broker)", err)
	}
	return &tlsMaterial{server: rot.ServerTLSConfig(pki.IdentityApp, pki.IdentityBroker), agent: rot.ClientTLSConfig(pki.IdentityAgent), rot: rot}, nil
}

// manualTLS builds static configs from explicit files (no rotation).
func manualTLS(certFile, keyFile, caFile string) (*tlsMaterial, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load certificate: %w", err)
	}
	data, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("CA bundle: no certificates found")
	}
	server := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	return &tlsMaterial{server: server, agent: identityClient(cert, pool, pki.IdentityAgent)}, nil
}

// identityClient verifies the server chain against pool and its component
// identity, independent of the dialled host name.
func identityClient(cert tls.Certificate, pool *x509.CertPool, want string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true, //nolint:gosec // chain + identity verified in VerifyConnection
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
			if id, _ := pki.IdentityFromCert(leaf); !slices.Contains([]string{want}, id) {
				return fmt.Errorf("peer identity %q, want %q", id, want)
			}
			return nil
		},
	}
}
