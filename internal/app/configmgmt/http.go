package configmgmt

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// maxBodyBytes bounds request bodies (candidate content + JSON overhead).
const maxBodyBytes = 5 << 20

// Register mounts the config-management API under /api/v1/configs. See API.md.
func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/configs/captured", s.hListConfigs)
	mux.HandleFunc("GET /api/v1/configs/captured/{id}", s.hGetConfig)
	mux.HandleFunc("GET /api/v1/configs/captured/{id}/content", s.hConfigContent)
	mux.HandleFunc("POST /api/v1/configs/capture", s.hCapture)
	mux.HandleFunc("POST /api/v1/configs/preview", s.hPreview)
	mux.HandleFunc("POST /api/v1/configs/deploy", s.hDeploy)
	mux.HandleFunc("GET /api/v1/configs/changes", s.hListChanges)
	mux.HandleFunc("GET /api/v1/configs/changes/{id}", s.hGetChange)
	mux.HandleFunc("GET /api/v1/configs/jobs", s.hListJobs)
	mux.HandleFunc("GET /api/v1/configs/jobs/{id}", s.hGetJob)
}

// principalFrom resolves the v1 principal (ADR-006: anonymous + source).
func principalFrom(r *http.Request) contracts.Principal {
	src := contracts.SourceREST
	if r.Header.Get("X-CSD-Client") == "web" {
		src = contracts.SourceWeb
	}
	return contracts.Principal{Name: "anonymous", Source: src, ClientID: r.Header.Get("X-CSD-Client-Id"), Remote: r.RemoteAddr}
}

func httpStatus(code contracts.ErrorCode) int {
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

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, err error) {
	ce, ok := asContractErr(err)
	if !ok {
		ce = contracts.Errf(contracts.ErrInternal, err.Error())
	}
	writeJSON(w, httpStatus(ce.Code), map[string]any{"error": ce})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErr(w, contracts.Errf(contracts.ErrResourceLimit, "request body too large"))
		} else {
			writeErr(w, contracts.Errf(contracts.ErrInvalid, "invalid JSON: "+err.Error()))
		}
		return false
	}
	return true
}

func limitParam(r *http.Request) int {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	return n
}

func (s *Service) hListConfigs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p, err := s.d.Configs.List(r.Context(), q.Get("device_id"), q.Get("cursor"), limitParam(r))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Service) hGetConfig(w http.ResponseWriter, r *http.Request) {
	m, err := s.d.Configs.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Service) hConfigContent(w http.ResponseWriter, r *http.Request) {
	m, err := s.d.Configs.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	rc, err := s.d.Configs.Open(r.Context(), m.ID)
	if err != nil {
		writeErr(w, err)
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Config-SHA256", m.SHA256)
	w.Header().Set("Content-Length", strconv.FormatInt(m.Size, 10))
	_, _ = io.Copy(w, rc)
}

func (s *Service) hCapture(w http.ResponseWriter, r *http.Request) {
	var req CaptureRequest
	if !decode(w, r, &req) {
		return
	}
	req.Principal = principalFrom(r)
	j, err := s.StartCapture(r.Context(), req)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j)
}

func (s *Service) hPreview(w http.ResponseWriter, r *http.Request) {
	var req PreviewRequest
	if !decode(w, r, &req) {
		return
	}
	req.Principal = principalFrom(r)
	ch, err := s.Preview(r.Context(), req)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, ch)
}

func (s *Service) hDeploy(w http.ResponseWriter, r *http.Request) {
	var req DeployRequest
	if !decode(w, r, &req) {
		return
	}
	req.Principal = principalFrom(r)
	j, err := s.StartDeploy(r.Context(), req)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j)
}

func (s *Service) hListChanges(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p, err := s.ListChanges(r.Context(), q.Get("device_id"), q.Get("cursor"), limitParam(r))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Service) hGetChange(w http.ResponseWriter, r *http.Request) {
	c, err := s.GetChange(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, c)
}

func (s *Service) hListJobs(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, contracts.Page[Job]{Items: s.Jobs()})
}

func (s *Service) hGetJob(w http.ResponseWriter, r *http.Request) {
	j, err := s.Job(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, j)
}
