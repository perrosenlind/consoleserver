package plugin

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Register mounts the plugin REST API under /api/v1/plugins (see ABI.md,
// "REST API"). Callers wrap mux with the Principal/authz middleware.
func (m *Manager) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/plugins", m.hList)
	mux.HandleFunc("POST /api/v1/plugins", m.hInstall)
	mux.HandleFunc("POST /api/v1/plugins/inspect", m.hInspect)
	mux.HandleFunc("POST /api/v1/plugins/install-from-git", m.hInstallGit)
	mux.HandleFunc("GET /api/v1/plugins/{id}", m.hGet)
	mux.HandleFunc("DELETE /api/v1/plugins/{id}", m.hRemove)
	mux.HandleFunc("GET /api/v1/plugins/{id}/permissions", m.hPermissions)
	mux.HandleFunc("POST /api/v1/plugins/{id}/approve", m.hApprove)
	mux.HandleFunc("POST /api/v1/plugins/{id}/enable", m.hEnable)
	mux.HandleFunc("POST /api/v1/plugins/{id}/disable", m.hDisable)
	mux.HandleFunc("POST /api/v1/plugins/{id}/update", m.hUpdate)
	mux.HandleFunc("POST /api/v1/plugins/{id}/rollback", m.hRollback)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

var codeStatus = map[contracts.ErrorCode]int{
	contracts.ErrNotFound: 404, contracts.ErrInvalid: 400, contracts.ErrConflict: 409, contracts.ErrLocked: 409,
	contracts.ErrTXDenied: 409, contracts.ErrRiskBlocked: 403, contracts.ErrApprovalRequired: 409,
	contracts.ErrResourceLimit: 429, contracts.ErrUnavailable: 503, contracts.ErrInternal: 500, contracts.ErrForbidden: 403,
}

// toAPIError maps an error to the uniform envelope. Note: approval_required
// here means "an operator must approve grants first" and is reported as 409
// (nothing was queued), unlike the 202 used for queued TX approvals.
func toAPIError(err error) (int, *contracts.Error) {
	var ce *contracts.Error
	var ve *ValidationError
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &ce):
		st, ok := codeStatus[ce.Code]
		if !ok {
			st = 500
		}
		return st, ce
	case errors.As(err, &ve):
		return 400, &contracts.Error{Code: contracts.ErrInvalid, Message: ve.Error(), Details: map[string]any{"problems": ve.Problems}}
	case errors.Is(err, ErrArchive):
		return 400, &contracts.Error{Code: contracts.ErrInvalid, Message: err.Error()}
	case errors.As(err, &mbe):
		return 413, &contracts.Error{Code: contracts.ErrResourceLimit, Message: "upload too large"}
	}
	return 500, &contracts.Error{Code: contracts.ErrInternal, Message: err.Error()}
}

func writeErr(w http.ResponseWriter, err error) {
	st, ce := toAPIError(err)
	writeJSON(w, st, map[string]any{"error": ce})
}

// archiveBody returns the uploaded archive: either the raw body
// (application/gzip, application/zip, application/octet-stream) or the
// "file" part of a multipart/form-data upload.
func (m *Manager) archiveBody(w http.ResponseWriter, r *http.Request) (io.Reader, error) {
	lim := m.cfg.Limits.withDefaults()
	r.Body = http.MaxBytesReader(w, r.Body, lim.MaxArchiveBytes+1<<20)
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct == "multipart/form-data" {
		mr, err := r.MultipartReader()
		if err != nil {
			return nil, &contracts.Error{Code: contracts.ErrInvalid, Message: "multipart: " + err.Error()}
		}
		for {
			part, err := mr.NextPart()
			if err != nil {
				return nil, &contracts.Error{Code: contracts.ErrInvalid, Message: "multipart upload needs a \"file\" part"}
			}
			if part.FormName() == "file" {
				return part, nil
			}
			part.Close()
		}
	}
	return r.Body, nil
}

func (m *Manager) hList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, contracts.Page[Info]{Items: m.List()})
}

func (m *Manager) hGet(w http.ResponseWriter, r *http.Request) {
	in, err := m.Get(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, in)
}

func (m *Manager) hInspect(w http.ResponseWriter, r *http.Request) {
	body, err := m.archiveBody(w, r)
	if err != nil {
		writeErr(w, err)
		return
	}
	ins, err := m.Inspect(r.Context(), body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, ins)
}

func (m *Manager) hInstall(w http.ResponseWriter, r *http.Request) {
	body, err := m.archiveBody(w, r)
	if err != nil {
		writeErr(w, err)
		return
	}
	in, err := m.Install(r.Context(), body)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, in)
}

type gitRequest struct {
	URL string `json:"url"`
	Ref string `json:"ref,omitempty"`
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, v any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return &contracts.Error{Code: contracts.ErrInvalid, Message: "invalid JSON body: " + err.Error()}
	}
	return nil
}

func (m *Manager) hInstallGit(w http.ResponseWriter, r *http.Request) {
	var req gitRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeErr(w, err)
		return
	}
	in, err := m.InstallGit(r.Context(), req.URL, req.Ref)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 201, in)
}

func (m *Manager) hPermissions(w http.ResponseWriter, r *http.Request) {
	in, err := m.Get(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	req, err := m.Requested(in.ID)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"plugin_id": in.ID, "version": in.Version, "approved": in.Approved, "permissions": in.Permissions,
		"granted": in.Granted, "signature": in.Signature, "pending_update": in.PendingUpdate,
		"requested": req,
	})
}

func (m *Manager) hApprove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Version string `json:"version,omitempty"`
	}
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeErr(w, err)
		return
	}
	in, err := m.Approve(r.Context(), r.PathValue("id"), req.Version)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, in)
}

func (m *Manager) hEnable(w http.ResponseWriter, r *http.Request) {
	in, err := m.Enable(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, in)
}

func (m *Manager) hDisable(w http.ResponseWriter, r *http.Request) {
	in, err := m.Disable(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, in)
}

func (m *Manager) hUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var (
		in  Info
		err error
	)
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); strings.EqualFold(ct, "application/json") {
		var req gitRequest
		if err := decodeJSONBody(w, r, &req); err != nil {
			writeErr(w, err)
			return
		}
		in, err = m.UpdateGit(r.Context(), id, req.URL, req.Ref)
	} else {
		var body io.Reader
		if body, err = m.archiveBody(w, r); err == nil {
			in, err = m.Update(r.Context(), id, body)
		}
	}
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, in)
}

func (m *Manager) hRollback(w http.ResponseWriter, r *http.Request) {
	in, err := m.Rollback(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, in)
}

func (m *Manager) hRemove(w http.ResponseWriter, r *http.Request) {
	if err := m.Remove(r.Context(), r.PathValue("id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
