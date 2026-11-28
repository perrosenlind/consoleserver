package policy

import (
	"io"
	"net/http"
	"strconv"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
	"github.com/perrosenlind/consoleserver/internal/broker/api"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Register mounts the policy endpoints on the broker API mux (app identity
// only, like everything under /broker/v1):
//
//	POST /broker/v1/policy/reload                        -> Summary
//	GET  /broker/v1/policy                               -> Summary
//	GET  /broker/v1/approvals?state=&session_id=&limit=  -> Page<Approval>
//	GET  /broker/v1/approvals/{approval_id}              -> Approval
//	POST /broker/v1/sessions/{id}/approvals/{approval_id} {"decision":"approve|deny","decided_by":".."} -> Approval
func (p *Policy) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /broker/v1/policy/reload", func(w http.ResponseWriter, r *http.Request) {
		sum, err := p.Reload(r.Context())
		if err != nil {
			api.WriteError(w, contracts.Errf(contracts.ErrUnavailable, "policy reload failed: "+err.Error()))
			return
		}
		api.WriteJSON(w, http.StatusOK, sum)
	})
	mux.HandleFunc("GET /broker/v1/policy", func(w http.ResponseWriter, _ *http.Request) {
		api.WriteJSON(w, http.StatusOK, p.Summary())
	})
	mux.HandleFunc("GET /broker/v1/approvals", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		f := risk.ListFilter{State: contracts.ApprovalState(q.Get("state")), SessionID: q.Get("session_id"), Source: contracts.Source(q.Get("source"))}
		if v := q.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				api.WriteError(w, contracts.Errf(contracts.ErrInvalid, "invalid limit"))
				return
			}
			f.Limit = n
		}
		as, err := p.list(r.Context(), f)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		api.WriteJSON(w, http.StatusOK, contracts.Page[contracts.Approval]{Items: as})
	})
	mux.HandleFunc("GET /broker/v1/approvals/{approval_id}", func(w http.ResponseWriter, r *http.Request) {
		a, err := p.approvals.Get(r.Context(), r.PathValue("approval_id"))
		if err != nil {
			api.WriteError(w, err)
			return
		}
		api.WriteJSON(w, http.StatusOK, a)
	})
	mux.HandleFunc("POST /broker/v1/sessions/{id}/approvals/{approval_id}", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Decision  string              `json:"decision"`
			DecidedBy string              `json:"decided_by"`
			Principal contracts.Principal `json:"principal"`
		}
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
		if err == nil {
			err = decodeBody(data, &body)
		}
		if err != nil {
			api.WriteError(w, contracts.Errf(contracts.ErrInvalid, "invalid JSON body"))
			return
		}
		ctx, id := r.Context(), r.PathValue("approval_id")
		a, err := p.approvals.Get(ctx, id)
		if err != nil {
			api.WriteError(w, err)
			return
		}
		if a.SessionID != "" && a.SessionID != r.PathValue("id") {
			api.WriteError(w, contracts.Errf(contracts.ErrNotFound, "approval "+id+" does not belong to this session"))
			return
		}
		by := body.DecidedBy
		if by == "" {
			by = body.Principal.Name
		}
		if by == "" {
			by = "anonymous"
		}
		switch body.Decision {
		case "approve", "approved":
			a, err = p.approvals.Approve(ctx, id, by)
		case "deny", "denied":
			a, err = p.approvals.Deny(ctx, id, by)
		default:
			api.WriteError(w, contracts.Errf(contracts.ErrInvalid, `decision must be "approve" or "deny"`))
			return
		}
		if err != nil {
			api.WriteError(w, err)
			return
		}
		api.WriteJSON(w, http.StatusOK, a)
	})
}
