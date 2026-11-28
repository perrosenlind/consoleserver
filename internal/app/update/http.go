package update

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Register mounts the REST API under /api/v1/system/updates (see API.md). Callers wrap mux with
// the usual Principal/authz and cross-origin middleware (ADR-026).
func (s *Service) Register(mux *http.ServeMux) {
	const p = "/api/v1/system/updates"
	mux.HandleFunc("GET "+p, s.hStatus)
	mux.HandleFunc("GET "+p+"/status", s.hStatus)
	mux.HandleFunc("POST "+p+"/inspect", s.hInspect)
	mux.HandleFunc("GET "+p+"/uploads", s.hUploads)
	mux.HandleFunc("POST "+p+"/uploads", s.hUpload)
	mux.HandleFunc("GET "+p+"/uploads/{id}", s.hGetUpload)
	mux.HandleFunc("DELETE "+p+"/uploads/{id}", s.hDeleteUpload)
	mux.HandleFunc("POST "+p+"/uploads/{id}/apply", s.hApply)
	mux.HandleFunc("GET "+p+"/jobs/{id}", s.hJob)
	mux.HandleFunc("GET "+p+"/history", s.hHistory)
	mux.HandleFunc("POST "+p+"/rollback", s.hRollback)
	mux.HandleFunc("GET "+p+"/os-packages", s.hOSList)
	mux.HandleFunc("POST "+p+"/os-packages/upgrade", s.hOSUpgrade)
	mux.HandleFunc("POST "+p+"/channel/check", s.hChannelCheck)
	mux.HandleFunc("POST "+p+"/channel/download", s.hChannelDownload)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

var codeStatus = map[contracts.ErrorCode]int{
	contracts.ErrNotFound: 404, contracts.ErrInvalid: 400, contracts.ErrConflict: 409,
	contracts.ErrResourceLimit: 413, contracts.ErrUnavailable: 503, contracts.ErrForbidden: 403,
}

func writeErr(w http.ResponseWriter, err error) {
	var ce *contracts.Error
	var mbe *http.MaxBytesError
	switch {
	case errors.As(err, &ce):
		st, ok := codeStatus[ce.Code]
		if !ok {
			st = 500
		}
		writeJSON(w, st, map[string]any{"error": ce})
	case errors.As(err, &mbe):
		writeJSON(w, 413, map[string]any{"error": &contracts.Error{Code: contracts.ErrResourceLimit, Message: "upload too large"}})
	default:
		writeJSON(w, 500, map[string]any{"error": &contracts.Error{Code: contracts.ErrInternal, Message: err.Error()}})
	}
}

// decodeBody decodes an optional small JSON body.
func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	err := json.NewDecoder(r.Body).Decode(dst)
	if err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, &contracts.Error{Code: contracts.ErrInvalid, Message: "invalid JSON body: " + err.Error()})
		return false
	}
	return true
}

// bundleBody returns the uploaded bundle: the raw body (application/octet-stream or
// application/x-tar) or the "file" part of multipart/form-data, plus its size when known.
func (s *Service) bundleBody(w http.ResponseWriter, r *http.Request) (io.Reader, int64, error) {
	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxUploadBytes+1<<20)
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct == "multipart/form-data" {
		mr, err := r.MultipartReader()
		if err != nil {
			return nil, 0, &contracts.Error{Code: contracts.ErrInvalid, Message: "multipart: " + err.Error()}
		}
		for {
			part, err := mr.NextPart()
			if err != nil {
				return nil, 0, &contracts.Error{Code: contracts.ErrInvalid, Message: "multipart upload needs a \"file\" part"}
			}
			if part.FormName() == "file" {
				return part, -1, nil
			}
			part.Close()
		}
	}
	return r.Body, r.ContentLength, nil
}

func (s *Service) hStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.Status(r.Context()))
}

func (s *Service) hUpload(w http.ResponseWriter, r *http.Request) { s.upload(w, r, true) }

func (s *Service) hInspect(w http.ResponseWriter, r *http.Request) { s.upload(w, r, false) }

func (s *Service) upload(w http.ResponseWriter, r *http.Request, keep bool) {
	body, size, err := s.bundleBody(w, r)
	if err != nil {
		writeErr(w, err)
		return
	}
	u, err := s.Upload(r.Context(), body, size, "upload", keep)
	if err != nil {
		writeErr(w, err)
		return
	}
	st := 200
	if keep {
		st = 201
	}
	writeJSON(w, st, u)
}

func (s *Service) hUploads(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, contracts.Page[Upload]{Items: s.Uploads()})
}

func (s *Service) hGetUpload(w http.ResponseWriter, r *http.Request) {
	u, err := s.GetUpload(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, u)
}

func (s *Service) hDeleteUpload(w http.ResponseWriter, r *http.Request) {
	if err := s.DeleteUpload(r.PathValue("id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) hApply(w http.ResponseWriter, r *http.Request) {
	var opt ApplyOptions
	if !decodeBody(w, r, &opt) {
		return
	}
	j, err := s.Apply(r.Context(), r.PathValue("id"), opt)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 202, j)
}

func (s *Service) hJob(w http.ResponseWriter, r *http.Request) {
	j, err := s.Job(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, j)
}

func (s *Service) hHistory(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, contracts.Page[Job]{Items: s.History()})
}

func (s *Service) hRollback(w http.ResponseWriter, r *http.Request) {
	var opt RollbackOptions
	if !decodeBody(w, r, &opt) {
		return
	}
	j, err := s.Rollback(r.Context(), opt)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 202, j)
}

func (s *Service) hOSList(w http.ResponseWriter, r *http.Request) {
	refresh := r.URL.Query().Get("refresh")
	if refresh != "" && refresh != "0" && refresh != "1" && refresh != "true" && refresh != "false" {
		writeErr(w, errf(contracts.ErrInvalid, "refresh must be 1, 0, true or false"))
		return
	}
	ps, err := s.OSUpgradableRefresh(r.Context(), refresh == "1" || refresh == "true")
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, contracts.Page[Package]{Items: ps})
}

func (s *Service) hOSUpgrade(w http.ResponseWriter, r *http.Request) {
	var opt OSUpgradeOptions
	if !decodeBody(w, r, &opt) {
		return
	}
	j, err := s.OSUpgrade(r.Context(), opt)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 202, j)
}

func (s *Service) hChannelCheck(w http.ResponseWriter, r *http.Request) {
	info, err := s.CheckChannel(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 200, info)
}

func (s *Service) hChannelDownload(w http.ResponseWriter, r *http.Request) {
	j, err := s.Download(r.Context())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, 202, j)
}
