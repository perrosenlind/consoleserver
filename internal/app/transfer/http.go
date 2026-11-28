package transfer

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/app/files"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Handler exposes client jobs and server services over REST (see API.md).
type Handler struct {
	Jobs     *JobManager
	Services *ServiceManager
}

// Register mounts /api/v1/transfers and /api/v1/transfer/services.
func (h *Handler) Register(mux *http.ServeMux) {
	if h.Jobs != nil {
		mux.HandleFunc("POST /api/v1/transfers", h.submit)
		mux.HandleFunc("GET /api/v1/transfers", h.listJobs)
		mux.HandleFunc("GET /api/v1/transfers/{id}", h.getJob)
		mux.HandleFunc("DELETE /api/v1/transfers/{id}", h.cancelJob)
	}
	if h.Services != nil {
		mux.HandleFunc("GET /api/v1/transfer/services", h.listServices)
		mux.HandleFunc("POST /api/v1/transfer/services", h.createService)
		mux.HandleFunc("GET /api/v1/transfer/services/{name}", h.getService)
		mux.HandleFunc("POST /api/v1/transfer/services/{name}/start", h.startService)
		mux.HandleFunc("POST /api/v1/transfer/services/{name}/stop", h.stopService)
		mux.HandleFunc("DELETE /api/v1/transfer/services/{name}", h.deleteService)
	}
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return contracts.Errf(contracts.ErrInvalid, "invalid JSON body: "+err.Error())
	}
	return nil
}

func principalSource(r *http.Request) contracts.Source {
	if r.Header.Get("X-CSD-Client") == "web" {
		return contracts.SourceWeb
	}
	return contracts.SourceREST
}

func (h *Handler) submit(w http.ResponseWriter, r *http.Request) {
	var req Request
	if err := decode(r, &req); err != nil {
		files.WriteError(w, err)
		return
	}
	j, err := h.Jobs.Submit(req, principalSource(r))
	if err != nil {
		files.WriteError(w, err)
		return
	}
	files.WriteJSON(w, http.StatusAccepted, j)
}

func (h *Handler) listJobs(w http.ResponseWriter, r *http.Request) {
	files.WriteJSON(w, http.StatusOK, contracts.Page[Job]{Items: h.Jobs.List()})
}

func (h *Handler) getJob(w http.ResponseWriter, r *http.Request) {
	j, err := h.Jobs.Get(r.PathValue("id"))
	if err != nil {
		files.WriteError(w, err)
		return
	}
	files.WriteJSON(w, http.StatusOK, j)
}

func (h *Handler) cancelJob(w http.ResponseWriter, r *http.Request) {
	if err := h.Jobs.Cancel(r.PathValue("id")); err != nil {
		files.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listServices(w http.ResponseWriter, r *http.Request) {
	files.WriteJSON(w, http.StatusOK, contracts.Page[ServiceStatus]{Items: h.Services.List()})
}

func (h *Handler) createService(w http.ResponseWriter, r *http.Request) {
	var c ServerConfig
	if err := decode(r, &c); err != nil {
		files.WriteError(w, err)
		return
	}
	start := r.URL.Query().Get("start") != "0"
	st, err := h.Services.Create(r.Context(), c, start)
	if err != nil {
		files.WriteError(w, err)
		return
	}
	files.WriteJSON(w, http.StatusCreated, st)
}

func (h *Handler) getService(w http.ResponseWriter, r *http.Request) {
	st, err := h.Services.Get(r.PathValue("name"))
	if err != nil {
		files.WriteError(w, err)
		return
	}
	files.WriteJSON(w, http.StatusOK, st)
}

func (h *Handler) startService(w http.ResponseWriter, r *http.Request) {
	st, err := h.Services.Start(r.Context(), r.PathValue("name"))
	if err != nil {
		files.WriteError(w, err)
		return
	}
	files.WriteJSON(w, http.StatusOK, st)
}

func (h *Handler) stopService(w http.ResponseWriter, r *http.Request) {
	st, err := h.Services.Stop(r.Context(), r.PathValue("name"))
	if err != nil {
		files.WriteError(w, err)
		return
	}
	files.WriteJSON(w, http.StatusOK, st)
}

func (h *Handler) deleteService(w http.ResponseWriter, r *http.Request) {
	if err := h.Services.Delete(r.Context(), r.PathValue("name")); err != nil {
		files.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
