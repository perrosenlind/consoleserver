package health

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Register mounts the REST API:
//
//	GET /api/v1/health/dashboard?window=1h  -> Dashboard
//	GET /api/v1/health/conditions?all=true  -> {"items":[Condition]}
//	GET /api/v1/health/thresholds           -> Thresholds
//	PUT /api/v1/health/thresholds           partial Thresholds -> Thresholds
func (m *Monitor) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/health/dashboard", m.hDashboard)
	mux.HandleFunc("GET /api/v1/health/conditions", m.hConditions)
	mux.HandleFunc("GET /api/v1/health/thresholds", m.hGetThresholds)
	mux.HandleFunc("PUT /api/v1/health/thresholds", m.hPutThresholds)
}

const maxBody = 64 << 10

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
	var ce *contracts.Error
	if !errors.As(err, &ce) {
		ce = contracts.Errf(contracts.ErrInternal, err.Error())
	}
	code := http.StatusInternalServerError
	switch ce.Code {
	case contracts.ErrInvalid:
		code = http.StatusBadRequest
	case contracts.ErrNotFound:
		code = http.StatusNotFound
	case contracts.ErrUnavailable:
		code = http.StatusServiceUnavailable
	}
	writeJSON(w, code, map[string]any{"error": ce})
}

func (m *Monitor) hDashboard(w http.ResponseWriter, r *http.Request) {
	var window time.Duration
	if s := r.URL.Query().Get("window"); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d < 0 {
			writeError(w, contracts.Errf(contracts.ErrInvalid, "invalid window"))
			return
		}
		window = d
	}
	writeJSON(w, http.StatusOK, m.Dashboard(window))
}

func (m *Monitor) hConditions(w http.ResponseWriter, r *http.Request) {
	all := false
	if s := r.URL.Query().Get("all"); s != "" {
		v, err := strconv.ParseBool(s)
		if err != nil {
			writeError(w, contracts.Errf(contracts.ErrInvalid, "invalid all"))
			return
		}
		all = v
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": m.Conditions(all)})
}

func (m *Monitor) hGetThresholds(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, m.Thresholds())
}

func (m *Monitor) hPutThresholds(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil || len(b) > maxBody {
		writeError(w, contracts.Errf(contracts.ErrInvalid, "unreadable or too large body"))
		return
	}
	th, err := m.MergeThresholds(r.Context(), b)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, th)
}
