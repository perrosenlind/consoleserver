package notify

import (
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/app/events/restutil"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Register mounts /api/v1/notifications on mux.
func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/notifications/targets", s.hListTargets)
	mux.HandleFunc("POST /api/v1/notifications/targets", s.hCreateTarget)
	mux.HandleFunc("GET /api/v1/notifications/targets/{id}", s.hGetTarget)
	mux.HandleFunc("PUT /api/v1/notifications/targets/{id}", s.hUpdateTarget)
	mux.HandleFunc("DELETE /api/v1/notifications/targets/{id}", s.hDeleteTarget)
	mux.HandleFunc("POST /api/v1/notifications/targets/{id}/test", s.hTest)
	mux.HandleFunc("GET /api/v1/notifications/routes", s.hListRoutes)
	mux.HandleFunc("POST /api/v1/notifications/routes", s.hCreateRoute)
	mux.HandleFunc("PUT /api/v1/notifications/routes/{id}", s.hUpdateRoute)
	mux.HandleFunc("DELETE /api/v1/notifications/routes/{id}", s.hDeleteRoute)
	mux.HandleFunc("GET /api/v1/notifications/deliveries", s.hDeliveries)
}

func (s *Service) hListTargets(w http.ResponseWriter, r *http.Request) {
	restutil.WriteJSON(w, http.StatusOK, contracts.Page[Target]{Items: s.ListTargets()})
}

func (s *Service) hGetTarget(w http.ResponseWriter, r *http.Request) {
	t, err := s.GetTarget(r.PathValue("id"))
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, http.StatusOK, t)
}

func (s *Service) putTarget(w http.ResponseWriter, r *http.Request, id string, status int) {
	var t Target
	if err := restutil.DecodeJSON(r, &t); err != nil {
		restutil.WriteError(w, err)
		return
	}
	t.ID = id
	out, err := s.PutTarget(r.Context(), t)
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, status, out)
}

func (s *Service) hCreateTarget(w http.ResponseWriter, r *http.Request) {
	s.putTarget(w, r, "", http.StatusCreated)
}

func (s *Service) hUpdateTarget(w http.ResponseWriter, r *http.Request) {
	s.putTarget(w, r, r.PathValue("id"), http.StatusOK)
}

func (s *Service) hDeleteTarget(w http.ResponseWriter, r *http.Request) {
	if err := s.DeleteTarget(r.Context(), r.PathValue("id")); err != nil {
		restutil.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) hTest(w http.ResponseWriter, r *http.Request) {
	d, err := s.Test(r.Context(), r.PathValue("id"))
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, http.StatusOK, d)
}

func (s *Service) hListRoutes(w http.ResponseWriter, r *http.Request) {
	restutil.WriteJSON(w, http.StatusOK, contracts.Page[Route]{Items: s.ListRoutes()})
}

func (s *Service) putRoute(w http.ResponseWriter, r *http.Request, id string, status int) {
	var rt Route
	if err := restutil.DecodeJSON(r, &rt); err != nil {
		restutil.WriteError(w, err)
		return
	}
	rt.ID = id
	out, err := s.PutRoute(r.Context(), rt)
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, status, out)
}

func (s *Service) hCreateRoute(w http.ResponseWriter, r *http.Request) {
	s.putRoute(w, r, "", http.StatusCreated)
}

func (s *Service) hUpdateRoute(w http.ResponseWriter, r *http.Request) {
	s.putRoute(w, r, r.PathValue("id"), http.StatusOK)
}

func (s *Service) hDeleteRoute(w http.ResponseWriter, r *http.Request) {
	if err := s.DeleteRoute(r.Context(), r.PathValue("id")); err != nil {
		restutil.WriteError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Service) hDeliveries(w http.ResponseWriter, r *http.Request) {
	limit, err := restutil.QueryInt(r, "limit", 50, 200)
	if err != nil {
		restutil.WriteError(w, err)
		return
	}
	restutil.WriteJSON(w, http.StatusOK, contracts.Page[Delivery]{Items: s.Deliveries(r.URL.Query().Get("target_id"), limit)})
}
