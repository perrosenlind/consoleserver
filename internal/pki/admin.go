package pki

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/obs"
)

// Administrative endpoint paths (csdctl identity only, ADR-017).
const (
	IssuePath  = "/agent/v1/pki/issue"
	RevokePath = "/agent/v1/pki/revoke"
	CertsPath  = "/agent/v1/pki/certs"
	CAPath     = "/agent/v1/pki/ca"
)

// Issue bounds of the admin endpoint.
const (
	maxAdminLifetime = 365 * 24 * time.Hour
	maxAdminSANs     = 16
)

// RegisterAdmin mounts pki/issue, pki/revoke, pki/certs and pki/ca on mux.
// Every handler requires a verified client certificate of identity csdctl
// (in addition to the path matrix, which grants /agent/v1/pki to csdctl
// only). csdctl over mTLS is root-equivalent on the PKI, exactly like a local
// `csdctl pki` as root.
func RegisterAdmin(mux *http.ServeMux, ca *CA) {
	mux.Handle("POST "+IssuePath, adminOnly(issueHandler(ca)))
	mux.Handle("POST "+RevokePath, adminOnly(revokeHandler(ca)))
	mux.Handle("GET "+CertsPath, adminOnly(certsHandler(ca)))
	mux.Handle("GET "+CAPath, adminOnly(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write(ca.CertPEM())
	})))
}

func adminOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := IdentityFromRequest(r); !ok || id != IdentityCSDCtl {
			obs.WriteError(w, http.StatusForbidden, contracts.Errf(contracts.ErrForbidden, "PKI administration requires the csdctl identity"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRenewBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		obs.WriteError(w, http.StatusBadRequest, contracts.Errf(contracts.ErrInvalid, "invalid JSON body"))
		return false
	}
	return true
}

func issueOptions(req contracts.PKIIssueRequest) (IssueOptions, error) {
	opts := IssueOptions{Lifetime: time.Duration(req.Lifetime), DNSNames: req.DNSNames}
	if opts.Lifetime < 0 || opts.Lifetime > maxAdminLifetime {
		return opts, errors.New("lifetime must be between 0 and 8760h")
	}
	if len(req.DNSNames) > maxAdminSANs || len(req.IPAddresses) > maxAdminSANs {
		return opts, errors.New("too many SANs")
	}
	for _, s := range req.IPAddresses {
		ip := net.ParseIP(s)
		if ip == nil {
			return opts, errors.New("invalid IP address " + s)
		}
		opts.IPAddresses = append(opts.IPAddresses, ip)
	}
	return opts, nil
}

func issueHandler(ca *CA) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req contracts.PKIIssueRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		if err := checkComponent(req.Component); err != nil {
			obs.WriteError(w, http.StatusBadRequest, contracts.Errf(contracts.ErrInvalid, err.Error()))
			return
		}
		opts, err := issueOptions(req)
		if err != nil {
			obs.WriteError(w, http.StatusBadRequest, contracts.Errf(contracts.ErrInvalid, err.Error()))
			return
		}
		resp := contracts.PKIIssueResponse{Component: req.Component, CA: string(ca.CertPEM())}
		if req.CSR != "" {
			csr, err := ParseCSR([]byte(req.CSR))
			if err != nil {
				obs.WriteError(w, http.StatusBadRequest, contracts.Errf(contracts.ErrInvalid, err.Error()))
				return
			}
			if named, err := csrIdentity(csr); err == nil && named != req.Component {
				obs.WriteError(w, http.StatusBadRequest, contracts.Errf(contracts.ErrInvalid, "CSR names "+named+", not "+req.Component))
				return
			}
			iss, err := ca.SignCSR(csr, req.Component, opts)
			if err != nil {
				obs.WriteError(w, http.StatusBadRequest, contracts.Errf(contracts.ErrInvalid, err.Error()))
				return
			}
			resp.Serial, resp.NotAfter, resp.Certificate = iss.Serial, iss.NotAfter, string(iss.CertPEM)
		} else {
			iss, err := ca.IssueToDiskOwned(req.Component, opts)
			if err != nil {
				obs.WriteError(w, http.StatusInternalServerError, contracts.Errf(contracts.ErrInternal, err.Error()))
				return
			}
			resp.Serial, resp.NotAfter, resp.Path = iss.Serial, iss.NotAfter, ComponentDir(ca.stateDir, req.Component)
		}
		obs.WriteJSON(w, http.StatusOK, resp)
	})
}

func revokeHandler(ca *CA) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req contracts.PKIRevokeRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		if req.Target == "" || len(req.Target) > 128 {
			obs.WriteError(w, http.StatusBadRequest, contracts.Errf(contracts.ErrInvalid, "target required"))
			return
		}
		n, err := ca.RevokeTarget(req.Target)
		switch {
		case errors.Is(err, ErrNotFound):
			obs.WriteError(w, http.StatusNotFound, contracts.Errf(contracts.ErrNotFound, err.Error()))
		case err != nil:
			obs.WriteError(w, http.StatusBadRequest, contracts.Errf(contracts.ErrInvalid, err.Error()))
		default:
			obs.WriteJSON(w, http.StatusOK, contracts.PKIRevokeResponse{Revoked: n})
		}
	})
}

func certsHandler(ca *CA) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		recs, err := ca.List()
		if err != nil {
			obs.WriteError(w, http.StatusInternalServerError, contracts.Errf(contracts.ErrInternal, err.Error()))
			return
		}
		now := ca.now()
		items := make([]contracts.PKICert, 0, len(recs))
		for _, rc := range recs {
			items = append(items, contracts.PKICert{Serial: rc.Serial, Component: rc.Component, NotBefore: rc.NotBefore,
				NotAfter: rc.NotAfter, RevokedAt: rc.RevokedAt, Status: rc.Status(now)})
		}
		obs.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
	})
}
