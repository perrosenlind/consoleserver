package iface

import (
	"net/http"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Authorization actions.
const (
	ActionRead  = "network.read"
	ActionWrite = "network.write"
)

// LinkRequest is the body of PUT .../link.
type LinkRequest struct {
	Up bool `json:"up"`
	Options
}

// Register mounts the interface endpoints on mux:
//
//	GET    /agent/v1/network/interfaces
//	GET    /agent/v1/network/interfaces/{name}
//	PUT    /agent/v1/network/interfaces/{name}/static
//	POST   /agent/v1/network/interfaces/{name}/dhcp
//	DELETE /agent/v1/network/interfaces/{name}/dhcp
//	PUT    /agent/v1/network/interfaces/{name}/link
//	POST   /agent/v1/network/vlans
//	DELETE /agent/v1/network/vlans/{name}
//	GET    /agent/v1/network/transactions
//	GET    /agent/v1/network/transactions/{id}
//	POST   /agent/v1/network/transactions/{id}/confirm
//	POST   /agent/v1/network/transactions/{id}/revert
func (m *Manager) Register(mux *http.ServeMux, az httpx.Authorizer) {
	rd := func(h http.HandlerFunc) http.HandlerFunc { return httpx.Guard(az, ActionRead, h) }
	wr := func(h http.HandlerFunc) http.HandlerFunc { return httpx.Guard(az, ActionWrite, h) }

	mux.HandleFunc("GET /agent/v1/network/interfaces", rd(func(w http.ResponseWriter, r *http.Request) {
		list, err := m.List(r.Context())
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, contracts.Page[Interface]{Items: list})
	}))
	mux.HandleFunc("GET /agent/v1/network/interfaces/{name}", rd(func(w http.ResponseWriter, r *http.Request) {
		it, err := m.Get(r.Context(), r.PathValue("name"))
		httpx.Reply(w, it, err)
	}))
	mux.HandleFunc("PUT /agent/v1/network/interfaces/{name}/static", wr(func(w http.ResponseWriter, r *http.Request) {
		var req StaticRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := m.SetStatic(r.Context(), r.PathValue("name"), req)
		httpx.Reply(w, res, err)
	}))
	mux.HandleFunc("POST /agent/v1/network/interfaces/{name}/dhcp", wr(func(w http.ResponseWriter, r *http.Request) {
		var o Options
		if err := httpx.Decode(r, &o); err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := m.EnableDHCP(r.Context(), r.PathValue("name"), o)
		httpx.Reply(w, res, err)
	}))
	mux.HandleFunc("DELETE /agent/v1/network/interfaces/{name}/dhcp", wr(func(w http.ResponseWriter, r *http.Request) {
		o, err := optionsFromQuery(r)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := m.DisableDHCP(r.Context(), r.PathValue("name"), o)
		httpx.Reply(w, res, err)
	}))
	mux.HandleFunc("PUT /agent/v1/network/interfaces/{name}/link", wr(func(w http.ResponseWriter, r *http.Request) {
		var req LinkRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := m.SetLink(r.Context(), r.PathValue("name"), req.Up, req.Options)
		httpx.Reply(w, res, err)
	}))
	mux.HandleFunc("POST /agent/v1/network/vlans", wr(func(w http.ResponseWriter, r *http.Request) {
		var req VLANSpec
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		it, err := m.CreateVLAN(r.Context(), req)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusCreated, it)
	}))
	mux.HandleFunc("DELETE /agent/v1/network/vlans/{name}", wr(func(w http.ResponseWriter, r *http.Request) {
		o, err := optionsFromQuery(r)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := m.DeleteVLAN(r.Context(), r.PathValue("name"), o)
		httpx.Reply(w, res, err)
	}))
	mux.HandleFunc("GET /agent/v1/network/transactions", rd(func(w http.ResponseWriter, r *http.Request) {
		items := []Transaction{}
		if tx := m.Pending(); tx != nil {
			items = append(items, *tx)
		}
		httpx.WriteJSON(w, http.StatusOK, contracts.Page[Transaction]{Items: items})
	}))
	mux.HandleFunc("GET /agent/v1/network/transactions/{id}", rd(func(w http.ResponseWriter, r *http.Request) {
		tx := m.Pending()
		if tx == nil || tx.ID != r.PathValue("id") {
			httpx.WriteError(w, contracts.Errf(contracts.ErrNotFound, "no pending transaction "+r.PathValue("id")))
			return
		}
		httpx.WriteJSON(w, http.StatusOK, tx)
	}))
	mux.HandleFunc("POST /agent/v1/network/transactions/{id}/confirm", wr(func(w http.ResponseWriter, r *http.Request) {
		tx, err := m.Confirm(r.PathValue("id"))
		httpx.Reply(w, tx, err)
	}))
	mux.HandleFunc("POST /agent/v1/network/transactions/{id}/revert", wr(func(w http.ResponseWriter, r *http.Request) {
		tx, err := m.Revert(r.PathValue("id"))
		httpx.Reply(w, tx, err)
	}))
}

// optionsFromQuery reads ?revert_after=30s for DELETE requests (no body).
func optionsFromQuery(r *http.Request) (Options, error) {
	var o Options
	if v := r.URL.Query().Get("revert_after"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return o, contracts.Errf(contracts.ErrInvalid, "invalid revert_after: "+err.Error())
		}
		o.RevertAfter = contracts.Duration(d)
	}
	return o, nil
}
