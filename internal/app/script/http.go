package script

import (
	"context"
	"net/http"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/events/restutil"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Register mounts /api/v1/scripts on mux.
func (r *Runner) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/scripts", r.hList)
	mux.HandleFunc("POST /api/v1/scripts", r.hCreate)
	mux.HandleFunc("GET /api/v1/scripts/interpreters", r.hInterpreters)
	mux.HandleFunc("GET /api/v1/scripts/runs", r.hRuns)
	mux.HandleFunc("GET /api/v1/scripts/runs/{run}", r.hRun)
	mux.HandleFunc("POST /api/v1/scripts/runs/{run}/cancel", r.hCancel)
	mux.HandleFunc("GET /api/v1/scripts/{id}", r.hGet)
	mux.HandleFunc("PUT /api/v1/scripts/{id}", r.hUpdate)
	mux.HandleFunc("DELETE /api/v1/scripts/{id}", r.hDelete)
	mux.HandleFunc("POST /api/v1/scripts/{id}/run", r.hStart)
}

func (r *Runner) hList(w http.ResponseWriter, req *http.Request) {
	list, err := r.cfg.Store.List(req.Context())
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, http.StatusOK, contracts.Page[Script]{Items: list})
}

func (r *Runner) hGet(w http.ResponseWriter, req *http.Request) {
	s, err := r.cfg.Store.Get(req.Context(), req.PathValue("id"))
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, http.StatusOK, s)
}

func (r *Runner) save(w http.ResponseWriter, req *http.Request, id string, status int) {
	var s Script
	if err := restutil.DecodeJSON(req, &s); err != nil {
		restutil.WriteError(w, err)
		return
	}
	s.ID = id
	out, err := r.SaveScript(req.Context(), s)
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, status, out)
}

func (r *Runner) hCreate(w http.ResponseWriter, req *http.Request) {
	r.save(w, req, "", http.StatusCreated)
}

func (r *Runner) hUpdate(w http.ResponseWriter, req *http.Request) {
	r.save(w, req, req.PathValue("id"), http.StatusOK)
}

func (r *Runner) hDelete(w http.ResponseWriter, req *http.Request) {
	if err := r.cfg.Store.Delete(req.Context(), req.PathValue("id")); err != nil {
		restutil.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (r *Runner) hInterpreters(w http.ResponseWriter, req *http.Request) {
	restutil.WriteJSON(w, http.StatusOK, map[string]any{"interpreters": r.Interpreters()})
}

func (r *Runner) hStart(w http.ResponseWriter, req *http.Request) {
	var in struct {
		Params map[string]any     `json:"params"`
		Wait   contracts.Duration `json:"wait"` // block up to this long for completion (max 5m)
	}
	if err := restutil.DecodeJSON(req, &in); err != nil {
		restutil.WriteError(w, err)
		return
	}
	run, err := r.Start(req.Context(), req.PathValue("id"), in.Params, restutil.PrincipalFrom(req))
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	if d := time.Duration(in.Wait); d > 0 {
		if d > 5*time.Minute {
			d = 5 * time.Minute
		}
		ctx, cancel := context.WithTimeout(req.Context(), d)
		run, _ = r.Wait(ctx, run.ID)
		cancel()
	}
	status := http.StatusAccepted
	if run.final() {
		status = http.StatusOK
	}
	restutil.WriteJSON(w, status, run)
}

func (r *Runner) hRuns(w http.ResponseWriter, req *http.Request) {
	restutil.WriteJSON(w, http.StatusOK, contracts.Page[Run]{Items: r.Runs(req.URL.Query().Get("script_id"))})
}

func (r *Runner) hRun(w http.ResponseWriter, req *http.Request) {
	run, err := r.Get(req.PathValue("run"))
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, http.StatusOK, run)
}

func (r *Runner) hCancel(w http.ResponseWriter, req *http.Request) {
	if err := r.Cancel(req.PathValue("run")); err != nil {
		restutil.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}
