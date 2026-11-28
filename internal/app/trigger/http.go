package trigger

import (
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/app/events/restutil"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Register mounts /api/v1/triggers on mux.
func (e *Engine) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/triggers", e.hList)
	mux.HandleFunc("POST /api/v1/triggers", e.hCreate)
	mux.HandleFunc("POST /api/v1/triggers/test", e.hTestDef)
	mux.HandleFunc("GET /api/v1/triggers/actions", e.hActions)
	mux.HandleFunc("GET /api/v1/triggers/{id}", e.hGet)
	mux.HandleFunc("PUT /api/v1/triggers/{id}", e.hUpdate)
	mux.HandleFunc("DELETE /api/v1/triggers/{id}", e.hDelete)
	mux.HandleFunc("POST /api/v1/triggers/{id}/enable", e.hEnable(true))
	mux.HandleFunc("POST /api/v1/triggers/{id}/disable", e.hEnable(false))
	mux.HandleFunc("POST /api/v1/triggers/{id}/test", e.hTest)
}

func (e *Engine) hList(w http.ResponseWriter, r *http.Request) {
	restutil.WriteJSON(w, http.StatusOK, contracts.Page[TriggerView]{Items: e.List()})
}

func (e *Engine) hActions(w http.ResponseWriter, r *http.Request) {
	restutil.WriteJSON(w, http.StatusOK, map[string]any{"actions": e.ActionTypes(), "dropped_fires": e.DroppedFires()})
}

func (e *Engine) hGet(w http.ResponseWriter, r *http.Request) {
	v, err := e.Get(r.PathValue("id"))
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, http.StatusOK, v)
}

func (e *Engine) hCreate(w http.ResponseWriter, r *http.Request) {
	var t Trigger
	if err := restutil.DecodeJSON(r, &t); err != nil {
		restutil.WriteError(w, err)
		return
	}
	out, err := e.Create(r.Context(), t)
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, http.StatusCreated, out)
}

func (e *Engine) hUpdate(w http.ResponseWriter, r *http.Request) {
	var t Trigger
	if err := restutil.DecodeJSON(r, &t); err != nil {
		restutil.WriteError(w, err)
		return
	}
	out, err := e.Update(r.Context(), r.PathValue("id"), t)
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, http.StatusOK, out)
}

func (e *Engine) hDelete(w http.ResponseWriter, r *http.Request) {
	if err := e.Delete(r.Context(), r.PathValue("id")); err != nil {
		restutil.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (e *Engine) hEnable(on bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		out, err := e.SetEnabled(r.Context(), r.PathValue("id"), on)
		if err != nil {
			restutil.WriteError(w, err)
			return
		}
		restutil.WriteJSON(w, http.StatusOK, out)
	}
}

type testBody struct {
	Text    string   `json:"text"`
	Trigger *Trigger `json:"trigger,omitempty"`
}

func (e *Engine) writeTest(w http.ResponseWriter, t Trigger, text string) {
	res, err := e.Test(t, text)
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	if res == nil {
		res = []TestResult{}
	}
	restutil.WriteJSON(w, http.StatusOK, map[string]any{"matches": res})
}

func (e *Engine) hTest(w http.ResponseWriter, r *http.Request) {
	var b testBody
	if err := restutil.DecodeJSON(r, &b); err != nil {
		restutil.WriteError(w, err)
		return
	}
	v, err := e.Get(r.PathValue("id"))
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	e.writeTest(w, v.Trigger, b.Text)
}

func (e *Engine) hTestDef(w http.ResponseWriter, r *http.Request) {
	var b testBody
	if err := restutil.DecodeJSON(r, &b); err != nil {
		restutil.WriteError(w, err)
		return
	}
	if b.Trigger == nil {
		restutil.WriteError(w, contracts.Errf(contracts.ErrInvalid, "trigger required"))
		return
	}
	e.writeTest(w, *b.Trigger, b.Text)
}
