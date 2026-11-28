package storage

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const maxPolicyBody = 64 << 10

// Register mounts the storage REST endpoints on mux (see API.md).
func (m *Manager) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/storage/targets", func(w http.ResponseWriter, r *http.Request) {
		if !m.allow(w, r, "storage_targets.list", "storage_targets") {
			return
		}
		writeJSON(w, http.StatusOK, contracts.Page[Target]{Items: nonNil(m.Targets())})
	})
	mux.HandleFunc("POST /api/v1/storage/targets", func(w http.ResponseWriter, r *http.Request) {
		if !m.allow(w, r, "storage_targets.create", "storage_targets") {
			return
		}
		var t Target
		if !decodeBody(w, r, &t) {
			return
		}
		out, err := m.CreateTarget(r.Context(), t)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, out)
	})
	mux.HandleFunc("PUT /api/v1/storage/targets/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !m.allow(w, r, "storage_targets.update", "storage_targets:"+id) {
			return
		}
		var t Target
		if !decodeBody(w, r, &t) {
			return
		}
		if t.ID == "" {
			t.ID = id
		}
		if t.ID != id {
			writeError(w, invalid("body id must match the path id"))
			return
		}
		out, err := m.UpdateTarget(r.Context(), t)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, out)
	})
	mux.HandleFunc("DELETE /api/v1/storage/targets/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if !m.allow(w, r, "storage_targets.delete", "storage_targets:"+id) {
			return
		}
		q := r.URL.Query()
		opts := DeleteOptions{MigrateTo: q.Get("migrate_to")}
		if v := q.Get("orphan"); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				writeError(w, invalid("orphan must be a boolean"))
				return
			}
			opts.Orphan = b
		}
		if err := m.DeleteTarget(r.Context(), id, opts); err != nil {
			writeError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/v1/storage/routes", func(w http.ResponseWriter, r *http.Request) {
		if !m.allow(w, r, "storage_routes.list", "storage_routes") {
			return
		}
		writeJSON(w, http.StatusOK, contracts.Page[Route]{Items: nonNil(m.Routes())})
	})
	mux.HandleFunc("PUT /api/v1/storage/routes", func(w http.ResponseWriter, r *http.Request) {
		if !m.allow(w, r, "storage_routes.update", "storage_routes") {
			return
		}
		var body struct {
			Items []Route `json:"items"`
		}
		if !decodeBody(w, r, &body) {
			return
		}
		out, err := m.SetRoutes(r.Context(), body.Items)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, contracts.Page[Route]{Items: nonNil(out)})
	})
	mux.HandleFunc("GET /api/v1/storage/health", func(w http.ResponseWriter, r *http.Request) {
		if !m.allow(w, r, "storage_health.read", "storage_health") {
			return
		}
		writeJSON(w, http.StatusOK, contracts.Page[TargetHealth]{Items: m.Health(r.Context())})
	})
	mux.HandleFunc("GET /api/v1/storage/retention", func(w http.ResponseWriter, r *http.Request) {
		if !m.allow(w, r, "storage_retention.read", "storage_retention") {
			return
		}
		writeJSON(w, http.StatusOK, contracts.Page[Policy]{Items: m.Policies()})
	})
	mux.HandleFunc("PUT /api/v1/storage/retention", func(w http.ResponseWriter, r *http.Request) {
		if !m.allow(w, r, "storage_retention.update", "storage_retention") {
			return
		}
		var body struct {
			Items []Policy `json:"items"`
		}
		if !decodeBody(w, r, &body) {
			return
		}
		out, err := m.UpdatePolicies(r.Context(), body.Items)
		if err != nil {
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, contracts.Page[Policy]{Items: out})
	})
	mux.HandleFunc("POST /api/v1/storage/retention/run", func(w http.ResponseWriter, r *http.Request) {
		if !m.allow(w, r, "storage_retention.run", "storage_retention") {
			return
		}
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

// allow runs the configured authorizer (nil allows).
func (m *Manager) allow(w http.ResponseWriter, r *http.Request, action, resource string) bool {
	_, ok := restx.Allow(m.authz, w, r, action, resource)
	return ok
}

// decodeBody strictly decodes one JSON value bounded by maxPolicyBody.
func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxPolicyBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		writeError(w, invalid("invalid JSON body: "+err.Error()))
		return false
	}
	return true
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
