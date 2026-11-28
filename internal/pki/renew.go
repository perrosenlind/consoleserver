package pki

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/obs"
)

// Renewal and CRL endpoint paths hosted by the agent.
const (
	RenewPath  = "/agent/v1/pki/renew"
	CRLURLPath = "/agent/v1/pki/crl"
)

const maxRenewBody = 64 << 10

// RenewHandler serves POST /agent/v1/pki/renew. The caller must present a
// verified client certificate; the CSR (contracts.PKIRenewRequest) may only
// name the caller's own identity, and the issued certificate always carries
// that identity. Mount it behind the mTLS server config (and optionally
// Authorize with AgentMatrix).
func RenewHandler(ca *CA, opts IssueOptions) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			obs.WriteError(w, http.StatusMethodNotAllowed, contracts.Errf(contracts.ErrInvalid, "method not allowed"))
			return
		}
		id, ok := IdentityFromRequest(r)
		if !ok {
			obs.WriteError(w, http.StatusForbidden, contracts.Errf(contracts.ErrForbidden, "client certificate identity required"))
			return
		}
		var req contracts.PKIRenewRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRenewBody)).Decode(&req); err != nil {
			obs.WriteError(w, http.StatusBadRequest, contracts.Errf(contracts.ErrInvalid, "invalid JSON body"))
			return
		}
		csr, err := ParseCSR([]byte(req.CSR))
		if err != nil {
			obs.WriteError(w, http.StatusBadRequest, contracts.Errf(contracts.ErrInvalid, err.Error()))
			return
		}
		named, err := csrIdentity(csr)
		if err != nil || named != id {
			obs.WriteError(w, http.StatusForbidden, contracts.Errf(contracts.ErrForbidden, "CSR must name the caller identity "+id))
			return
		}
		iss, err := ca.SignCSR(csr, id, opts)
		if err != nil {
			obs.WriteError(w, http.StatusBadRequest, contracts.Errf(contracts.ErrInvalid, err.Error()))
			return
		}
		obs.WriteJSON(w, http.StatusOK, contracts.PKIRenewResponse{
			Certificate: string(iss.CertPEM), CA: string(iss.CAPEM), Serial: iss.Serial, NotAfter: iss.NotAfter,
		})
	})
}

// CRLHandler serves the current CRL (GET /agent/v1/pki/crl): DER
// (application/pkix-crl, RFC 5280 §4.2.1.13 distribution format) by default,
// PEM with ?format=pem. Any other format is 400.
func CRLHandler(ca *CA) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			obs.WriteError(w, http.StatusMethodNotAllowed, contracts.Errf(contracts.ErrInvalid, "method not allowed"))
			return
		}
		format := r.URL.Query().Get("format")
		if format != "" && format != "der" && format != "pem" {
			obs.WriteError(w, http.StatusBadRequest, contracts.Errf(contracts.ErrInvalid, "format must be der or pem"))
			return
		}
		crl, err := ca.CurrentCRL()
		if err != nil {
			obs.WriteError(w, http.StatusInternalServerError, contracts.Errf(contracts.ErrInternal, "CRL unavailable"))
			return
		}
		ctype := "application/x-pem-file"
		if format != "pem" {
			b, _ := pem.Decode(crl)
			if b == nil {
				obs.WriteError(w, http.StatusInternalServerError, contracts.Errf(contracts.ErrInternal, "CRL unavailable"))
				return
			}
			crl, ctype = b.Bytes, "application/pkix-crl"
		}
		w.Header().Set("Content-Type", ctype)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(crl)
	})
}

// RemoteRenewer returns a RenewFunc posting to agentURL+RenewPath with c
// (which must use the rotator's ClientTLSConfig("agent")).
func RemoteRenewer(c *http.Client, agentURL string) RenewFunc {
	return func(ctx context.Context, csrPEM []byte) ([]byte, []byte, error) {
		body, _ := json.Marshal(contracts.PKIRenewRequest{CSR: string(csrPEM)})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, agentURL+RenewPath, bytes.NewReader(body))
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		data, err := do(c, req)
		if err != nil {
			return nil, nil, err
		}
		var resp contracts.PKIRenewResponse
		if err := json.Unmarshal(data, &resp); err != nil {
			return nil, nil, fmt.Errorf("pki: renew response: %w", err)
		}
		var caPEM []byte
		if resp.CA != "" {
			caPEM = []byte(resp.CA)
		}
		return []byte(resp.Certificate), caPEM, nil
	}
}

// RemoteCRL returns a CRLFetchFunc fetching agentURL+CRLURLPath.
func RemoteCRL(c *http.Client, agentURL string) CRLFetchFunc {
	return func(ctx context.Context) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, agentURL+CRLURLPath, nil)
		if err != nil {
			return nil, err
		}
		return do(c, req)
	}
}

func do(c *http.Client, req *http.Request) ([]byte, error) {
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var env struct {
			Error *contracts.Error `json:"error"`
		}
		if json.Unmarshal(data, &env) == nil && env.Error != nil {
			return nil, env.Error
		}
		return nil, fmt.Errorf("pki: %s %s: HTTP %d", req.Method, req.URL.Path, resp.StatusCode)
	}
	return data, nil
}
