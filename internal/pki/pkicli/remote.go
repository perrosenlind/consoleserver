package pkicli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/pki"
)

// remote talks to the agent's /agent/v1/pki admin endpoints with the csdctl
// certificate in <state>/pki/csdctl/.
type remote struct {
	c   *http.Client
	url string
}

func newRemote(stateDir, agentURL string) (*remote, error) {
	if !strings.HasPrefix(agentURL, "https://") {
		return nil, usageError{"--agent must be an https:// URL"}
	}
	rot, err := pki.NewRotator(pki.RotatorOptions{StateDir: stateDir, Component: pki.IdentityCSDCtl,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		return nil, fmt.Errorf("csdctl client certificate in %s: %w", pki.ComponentDir(stateDir, pki.IdentityCSDCtl), err)
	}
	return &remote{c: rot.HTTPClient(pki.IdentityAgent), url: strings.TrimRight(agentURL, "/")}, nil
}

func (r *remote) call(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, r.url+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var env struct {
			Error *contracts.Error `json:"error"`
		}
		if json.Unmarshal(data, &env) == nil && env.Error != nil {
			return env.Error
		}
		return fmt.Errorf("%s %s: HTTP %d", method, path, resp.StatusCode)
	}
	return json.Unmarshal(data, out)
}

// issue issues for component through the agent. With outDir the key is generated here and
// cert.pem, key.pem and ca.pem are written to outDir; otherwise the agent writes them on the device.
func (r *remote) issue(req contracts.PKIIssueRequest, outDir string, stdout io.Writer) error {
	var keyPEM []byte
	if outDir != "" {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return err
		}
		csr, err := pki.NewCSR(req.Component, key)
		if err != nil {
			return err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return err
		}
		req.CSR = string(csr)
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	var resp contracts.PKIIssueResponse
	if err := r.call(http.MethodPost, pki.IssuePath, req, &resp); err != nil {
		return err
	}
	if outDir == "" {
		fmt.Fprintf(stdout, "issued %s serial %s (expires %s) on the device in %s\n", resp.Component, resp.Serial,
			resp.NotAfter.UTC().Format(time.RFC3339), resp.Path)
		return nil
	}
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return err
	}
	for name, f := range map[string]struct {
		data []byte
		mode os.FileMode
	}{pki.KeyFile: {keyPEM, 0o600}, pki.CertFile: {[]byte(resp.Certificate), 0o644}, pki.CAFile: {[]byte(resp.CA), 0o644}} {
		if err := os.WriteFile(filepath.Join(outDir, name), f.data, f.mode); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "issued %s serial %s (expires %s) in %s\n", resp.Component, resp.Serial,
		resp.NotAfter.UTC().Format(time.RFC3339), outDir)
	return nil
}

func (r *remote) revoke(target string, stdout io.Writer) error {
	var resp contracts.PKIRevokeResponse
	if err := r.call(http.MethodPost, pki.RevokePath, contracts.PKIRevokeRequest{Target: target}, &resp); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "revoked %d certificate(s); the agent's CRL is updated\n", resp.Revoked)
	return nil
}

func (r *remote) list() ([]pki.Record, error) {
	var resp struct {
		Items []contracts.PKICert `json:"items"`
	}
	if err := r.call(http.MethodGet, pki.CertsPath, nil, &resp); err != nil {
		return nil, err
	}
	out := make([]pki.Record, 0, len(resp.Items))
	for _, c := range resp.Items {
		out = append(out, pki.Record{Serial: c.Serial, Component: c.Component, NotBefore: c.NotBefore, NotAfter: c.NotAfter, RevokedAt: c.RevokedAt})
	}
	return out, nil
}
