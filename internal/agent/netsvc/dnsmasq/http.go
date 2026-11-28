package dnsmasq

import (
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Base is the HTTP path prefix of this package.
const Base = "/agent/v1/services/dnsmasq"

// Register mounts the dnsmasq endpoints on mux:
//
//	GET    /agent/v1/services/dnsmasq               -> Page<Status>
//	POST   /agent/v1/services/dnsmasq               Spec -> Status (create or replace)
//	GET    /agent/v1/services/dnsmasq/{id}          -> Status
//	DELETE /agent/v1/services/dnsmasq/{id}          -> 204
//	GET    /agent/v1/services/dnsmasq/{id}/leases   -> Page<Lease>
func (m *Manager) Register(mux *http.ServeMux, az httpx.Authorizer) {
	mux.HandleFunc("GET "+Base, httpx.Guard(az, "services.read", func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, contracts.Page[Status]{Items: m.List()}, nil)
	}))
	mux.HandleFunc("POST "+Base, httpx.Guard(az, "services.write", func(w http.ResponseWriter, r *http.Request) {
		var s Spec
		if err := httpx.Decode(r, &s); err != nil {
			httpx.WriteError(w, err)
			return
		}
		st, err := m.Start(r.Context(), s)
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("GET "+Base+"/{id}", httpx.Guard(az, "services.read", func(w http.ResponseWriter, r *http.Request) {
		st, err := m.Get(r.PathValue("id"))
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("DELETE "+Base+"/{id}", httpx.Guard(az, "services.write", func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, nil, m.Stop(r.Context(), r.PathValue("id")))
	}))
	mux.HandleFunc("GET "+Base+"/{id}/leases", httpx.Guard(az, "services.read", func(w http.ResponseWriter, r *http.Request) {
		l, err := m.Leases(r.PathValue("id"))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.Reply(w, contracts.Page[Lease]{Items: l}, nil)
	}))
}
