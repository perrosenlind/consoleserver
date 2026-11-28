package wificlient

import (
	"net/http"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Base is the HTTP prefix of the Wi-Fi client endpoints.
const Base = "/agent/v1/network/wifi"

// Authorization actions.
const (
	ActionRead  = "network.read"
	ActionWrite = "network.write"
)

func optionsFromQuery(r *http.Request) (Options, error) {
	var o Options
	if v := r.URL.Query().Get("revert_after"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return o, invalid("invalid revert_after %q", v)
		}
		o.RevertAfter = contracts.Duration(d)
	}
	return o, nil
}

// Register mounts the endpoints (see API.md "Wi-Fi client"):
//
//	GET    /agent/v1/network/wifi/interfaces
//	GET    /agent/v1/network/wifi/scan?interface=&rescan=auto|yes|no
//	GET    /agent/v1/network/wifi/status
//	GET    /agent/v1/network/wifi/profiles
//	POST   /agent/v1/network/wifi/profiles
//	POST   /agent/v1/network/wifi/profiles/bulk
//	GET    /agent/v1/network/wifi/profiles/export
//	PUT    /agent/v1/network/wifi/profiles/order
//	GET    /agent/v1/network/wifi/profiles/{id}
//	PUT    /agent/v1/network/wifi/profiles/{id}
//	DELETE /agent/v1/network/wifi/profiles/{id}[?revert_after=]
//	POST   /agent/v1/network/wifi/profiles/{id}/connect
//	POST   /agent/v1/network/wifi/profiles/{id}/disconnect
//	POST   /agent/v1/network/wifi/profiles/{id}/adopt
//	GET    /agent/v1/network/wifi/roaming
//	PUT    /agent/v1/network/wifi/roaming
//	GET    /agent/v1/network/wifi/transactions
//	GET    /agent/v1/network/wifi/transactions/{id}
//	POST   /agent/v1/network/wifi/transactions/{id}/confirm
//	POST   /agent/v1/network/wifi/transactions/{id}/revert
func (m *Manager) Register(mux *http.ServeMux, az httpx.Authorizer) {
	rd := func(h http.HandlerFunc) http.HandlerFunc { return httpx.Guard(az, ActionRead, h) }
	wr := func(h http.HandlerFunc) http.HandlerFunc { return httpx.Guard(az, ActionWrite, h) }
	body := func(w http.ResponseWriter, r *http.Request, v any) bool {
		if err := httpx.Decode(r, v); err != nil {
			httpx.WriteError(w, err)
			return false
		}
		return true
	}

	mux.HandleFunc("GET "+Base+"/interfaces", rd(func(w http.ResponseWriter, r *http.Request) {
		l, err := m.Radios(r.Context())
		httpx.Reply(w, contracts.Page[Radio]{Items: l}, err)
	}))
	mux.HandleFunc("GET "+Base+"/scan", rd(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		l, err := m.Scan(r.Context(), q.Get("interface"), q.Get("rescan"))
		if l == nil {
			l = []ScanResult{}
		}
		httpx.Reply(w, contracts.Page[ScanResult]{Items: l}, err)
	}))
	mux.HandleFunc("GET "+Base+"/status", rd(func(w http.ResponseWriter, r *http.Request) {
		st, err := m.Status(r.Context())
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("GET "+Base+"/profiles", rd(func(w http.ResponseWriter, r *http.Request) {
		l, err := m.List(r.Context())
		if l == nil {
			l = []Profile{}
		}
		httpx.Reply(w, contracts.Page[Profile]{Items: l}, err)
	}))
	mux.HandleFunc("POST "+Base+"/profiles", wr(func(w http.ResponseWriter, r *http.Request) {
		var req ProfileRequest
		if !body(w, r, &req) {
			return
		}
		res, err := m.Create(r.Context(), req)
		if err == nil {
			httpx.WriteJSON(w, http.StatusCreated, res)
			return
		}
		httpx.WriteError(w, err)
	}))
	mux.HandleFunc("POST "+Base+"/profiles/bulk", wr(func(w http.ResponseWriter, r *http.Request) {
		var req BulkRequest
		if !body(w, r, &req) {
			return
		}
		items, err := m.Bulk(r.Context(), req)
		httpx.Reply(w, contracts.Page[BulkItem]{Items: items}, err)
	}))
	mux.HandleFunc("GET "+Base+"/profiles/export", rd(func(w http.ResponseWriter, r *http.Request) {
		ex, err := m.Export(r.Context())
		httpx.Reply(w, ex, err)
	}))
	mux.HandleFunc("PUT "+Base+"/profiles/order", wr(func(w http.ResponseWriter, r *http.Request) {
		var req OrderRequest
		if !body(w, r, &req) {
			return
		}
		l, err := m.Order(r.Context(), req)
		httpx.Reply(w, contracts.Page[Profile]{Items: l}, err)
	}))
	mux.HandleFunc("GET "+Base+"/profiles/{id}", rd(func(w http.ResponseWriter, r *http.Request) {
		p, err := m.Get(r.Context(), r.PathValue("id"))
		httpx.Reply(w, p, err)
	}))
	mux.HandleFunc("PUT "+Base+"/profiles/{id}", wr(func(w http.ResponseWriter, r *http.Request) {
		var req ProfileRequest
		if !body(w, r, &req) {
			return
		}
		res, err := m.Update(r.Context(), r.PathValue("id"), req)
		httpx.Reply(w, res, err)
	}))
	mux.HandleFunc("DELETE "+Base+"/profiles/{id}", wr(func(w http.ResponseWriter, r *http.Request) {
		o, err := optionsFromQuery(r)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := m.Delete(r.Context(), r.PathValue("id"), o)
		httpx.Reply(w, res, err)
	}))
	mux.HandleFunc("POST "+Base+"/profiles/{id}/connect", wr(func(w http.ResponseWriter, r *http.Request) {
		var o Options
		if !body(w, r, &o) {
			return
		}
		res, err := m.Connect(r.Context(), r.PathValue("id"), o)
		httpx.Reply(w, res, err)
	}))
	mux.HandleFunc("POST "+Base+"/profiles/{id}/disconnect", wr(func(w http.ResponseWriter, r *http.Request) {
		var o Options
		if !body(w, r, &o) {
			return
		}
		res, err := m.Disconnect(r.Context(), r.PathValue("id"), o)
		httpx.Reply(w, res, err)
	}))
	mux.HandleFunc("POST "+Base+"/profiles/{id}/adopt", wr(func(w http.ResponseWriter, r *http.Request) {
		var req AdoptRequest
		if !body(w, r, &req) {
			return
		}
		res, err := m.Adopt(r.Context(), r.PathValue("id"), req)
		httpx.Reply(w, res, err)
	}))
	mux.HandleFunc("GET "+Base+"/roaming", rd(func(w http.ResponseWriter, r *http.Request) {
		st, err := m.Roaming(r.Context())
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("PUT "+Base+"/roaming", wr(func(w http.ResponseWriter, r *http.Request) {
		var req RoamingUpdate
		if !body(w, r, &req) {
			return
		}
		st, err := m.SetRoaming(r.Context(), req)
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("GET "+Base+"/transactions", rd(func(w http.ResponseWriter, r *http.Request) {
		items := []Transaction{}
		if t := m.Pending(); t != nil {
			items = append(items, *t)
		}
		httpx.Reply(w, contracts.Page[Transaction]{Items: items}, nil)
	}))
	mux.HandleFunc("GET "+Base+"/transactions/{id}", rd(func(w http.ResponseWriter, r *http.Request) {
		t, err := m.Transaction(r.PathValue("id"))
		httpx.Reply(w, t, err)
	}))
	mux.HandleFunc("POST "+Base+"/transactions/{id}/confirm", wr(func(w http.ResponseWriter, r *http.Request) {
		t, err := m.Confirm(r.PathValue("id"))
		httpx.Reply(w, t, err)
	}))
	mux.HandleFunc("POST "+Base+"/transactions/{id}/revert", wr(func(w http.ResponseWriter, r *http.Request) {
		t, err := m.Revert(r.PathValue("id"))
		httpx.Reply(w, t, err)
	}))
}
