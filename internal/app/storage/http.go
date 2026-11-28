package storage

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const maxPolicyBody = 64 << 10

// Register mounts the storage REST endpoints on mux (see API.md).
func (m *Manager) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/storage/targets", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, contracts.Page[Target]{Items: nonNil(m.Targets())})
	})
	mux.HandleFunc("GET /api/v1/storage/routes", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, contracts.Page[Route]{Items: nonNil(m.Routes())})
	})
	mux.HandleFunc("GET /api/v1/storage/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, contracts.Page[TargetHealth]{Items: m.Health(r.Context())})
	})
	mux.HandleFunc("GET /api/v1/storage/retention", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, contracts.Page[Policy]{Items: m.Policies()})
	})
	mux.HandleFunc("PUT /api/v1/storage/retention", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Items []Policy `json:"items"`
		}
		dec := json.NewDecoder(io.LimitReader(r.Body, maxPolicyBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&body); err != nil {
			writeError(w, invalid("invalid JSON body: "+err.Error()))
			return
		}
		if err := m.SetPolicies(body.Items); err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, contracts.Page[Policy]{Items: m.Policies()})
	})
	mux.HandleFunc("POST /api/v1/storage/retention/run", func(w http.ResponseWriter, r *http.Request) {
		dry := true // safe default: applying requires dry_run=0|false explicitly
		if v := r.URL.Query().Get("dry_run"); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				writeError(w, invalid("dry_run must be a boolean"))
				return
			}
			dry = b
		}
		rep, err := m.RunRetention(r.Context(), dry)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, rep)
	})
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func statusFor(code contracts.ErrorCode) int {
	switch code {
	case contracts.ErrNotFound:
		return http.StatusNotFound
	case contracts.ErrInvalid:
		return http.StatusBadRequest
	case contracts.ErrConflict, contracts.ErrLocked, contracts.ErrTXDenied:
		return http.StatusConflict
	case contracts.ErrRiskBlocked, contracts.ErrForbidden:
		return http.StatusForbidden
	case contracts.ErrApprovalRequired:
		return http.StatusAccepted
	case contracts.ErrResourceLimit:
		return http.StatusTooManyRequests
	case contracts.ErrUnavailable:
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

func writeError(w http.ResponseWriter, err error) {
	var ce *contracts.Error
	if !errors.As(err, &ce) {
		ce = contracts.Errf(contracts.ErrInternal, err.Error())
	}
	writeJSON(w, statusFor(ce.Code), map[string]any{"error": ce})
}
