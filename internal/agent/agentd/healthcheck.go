package agentd

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/obs"
	"github.com/perrosenlind/consoleserver/internal/pki"
)

// Healthcheck queries GET /agent/v1/health of the running agent with the
// agent's own certificate and prints the report. It returns 0 for ok or
// degraded and 1 otherwise (container HEALTHCHECK / scripts).
func Healthcheck(ctx context.Context, s *Settings, out io.Writer) int {
	hc, scheme, err := healthClient(s)
	if err != nil {
		fmt.Fprintln(out, "unhealthy:", err)
		return 1
	}
	return probe(ctx, hc, scheme+"://"+dialAddr(s.Listen)+"/agent/v1/health", out)
}

func healthClient(s *Settings) (*http.Client, string, error) {
	if s.InsecureDev {
		return &http.Client{Timeout: 5 * time.Second}, "http", nil
	}
	var cfg *tls.Config
	if s.ManualTLS() {
		cert, err := tls.LoadX509KeyPair(s.TLSCert, s.TLSKey)
		if err != nil {
			return nil, "", err
		}
		pool, err := loadPool(s.ClientCA)
		if err != nil {
			return nil, "", err
		}
		cfg = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, RootCAs: pool,
			InsecureSkipVerify: true, //nolint:gosec // chain verified below; IP SANs are not required
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("no server certificate")
				}
				_, err := cs.PeerCertificates[0].Verify(x509Opts(pool))
				return err
			}}
	} else {
		rot, err := pki.NewRotator(pki.RotatorOptions{StateDir: s.StateDir, Component: pki.IdentityAgent,
			Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			return nil, "", err
		}
		cfg = rot.ClientTLSConfig(pki.IdentityAgent)
	}
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg}}, "https", nil
}

// probe GETs url and evaluates a contracts.Health body.
func probe(ctx context.Context, hc *http.Client, url string, out io.Writer) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		fmt.Fprintln(out, "unhealthy:", err)
		return 1
	}
	resp, err := hc.Do(req)
	if err != nil {
		fmt.Fprintln(out, "unhealthy:", err)
		return 1
	}
	defer resp.Body.Close()
	var h contracts.Health
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&h); err != nil || h.Status == "" {
		fmt.Fprintf(out, "unhealthy: HTTP %d\n", resp.StatusCode)
		return 1
	}
	fmt.Fprintf(out, "%s %s %s\n", h.Component, h.Status, h.Version)
	if h.Status == obs.StatusOK || h.Status == obs.StatusDegraded {
		return 0
	}
	return 1
}

func x509Opts(pool *x509.CertPool) x509.VerifyOptions {
	return x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
}
