package vendorapi

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/vendor"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Register mounts the REST routes.
func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/vendors", s.listProfiles)
	mux.HandleFunc("GET /api/v1/vendors/{id}", s.getProfile)
	mux.HandleFunc("GET /api/v1/vendors/{id}/highlight", s.highlight)
	mux.HandleFunc("GET /api/v1/highlight/{id}", s.highlight)
	if s.d.ProfileAliases {
		mux.HandleFunc("GET /api/v1/vendor-profiles", s.listProfiles)
		mux.HandleFunc("GET /api/v1/vendor-profiles/{id}", s.getProfile)
	}
	mux.HandleFunc("GET /api/v1/cli/search", s.search)
	mux.HandleFunc("POST /api/v1/cli/complete", s.complete)
	mux.HandleFunc("POST /api/v1/autocomplete", s.complete)
	mux.HandleFunc("POST /api/v1/devices/{id}/fingerprint", s.fingerprint)
}

func (s *Service) allow(w http.ResponseWriter, r *http.Request, action, resource string) (contracts.Principal, bool) {
	return restx.Allow(s.d.Authz, w, r, action, resource)
}

func (s *Service) listProfiles(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, "vendors.list", ""); !ok {
		return
	}
	q, ok := restx.ParsePage(w, r)
	if !ok {
		return
	}
	ps := s.reg().Profiles()
	slices.SortFunc(ps, func(a, b vendor.ProfileInfo) int { return strings.Compare(a.ID, b.ID) })
	restx.WriteJSON(w, http.StatusOK, restx.Paginate(ps, func(p vendor.ProfileInfo) string { return p.ID }, q))
}

func (s *Service) getProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "vendors.get", id); !ok {
		return
	}
	p, err := s.Profile(id)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, p)
}

func (s *Service) highlight(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.allow(w, r, "vendors.highlight", id); !ok {
		return
	}
	vid, ok := ResolveVendor(s.reg(), id)
	if !ok && id != "common" {
		restx.WriteError(w, notFound("vendor profile", id))
		return
	}
	restx.WriteJSON(w, http.StatusOK, s.reg().HighlightRules(vid))
}

func (s *Service) search(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, "cli.search", ""); !ok {
		return
	}
	q := r.URL.Query()
	req := SearchRequest{Query: q.Get("q"), Vendor: q.Get("vendor"), Platform: q.Get("platform"), DeviceID: q.Get("device_id")}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxSearchLimit {
			restx.WriteError(w, restx.InvalidField("limit", "must be 1..100"))
			return
		}
		req.Limit = n
	}
	res, err := s.Search(r.Context(), req)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, contracts.Page[vendor.SearchResult]{Items: res})
}

func (s *Service) complete(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.allow(w, r, "cli.complete", ""); !ok {
		return
	}
	var req CompleteRequest
	if !restx.Decode(w, r, &req, false) {
		return
	}
	res, err := s.Complete(r.Context(), req)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, contracts.Page[vendor.Suggestion]{Items: res})
}

func (s *Service) fingerprint(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	p, ok := s.allow(w, r, "devices.fingerprint", id)
	if !ok {
		return
	}
	var req FingerprintRequest
	if !restx.Decode(w, r, &req, true) {
		return
	}
	res, err := s.Fingerprint(r.Context(), id, req, p)
	if err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, res)
}
