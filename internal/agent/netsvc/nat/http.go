package nat

import (
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
)

// Base is the HTTP path prefix of this package.
const Base = "/agent/v1/services/nat"

// Register mounts the NAT endpoints on mux:
//
//	GET    /agent/v1/services/nat           -> Status
//	POST   /agent/v1/services/nat           Rule -> Rule (create or replace)
//	GET    /agent/v1/services/nat/ruleset   -> text/plain nft script currently applied
//	GET    /agent/v1/services/nat/{id}      -> Rule
//	DELETE /agent/v1/services/nat/{id}      -> 204
func (m *Manager) Register(mux *http.ServeMux, az httpx.Authorizer) {
	mux.HandleFunc("GET "+Base, httpx.Guard(az, "services.read", func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, m.Status(), nil)
	}))
	mux.HandleFunc("POST "+Base, httpx.Guard(az, "services.write", func(w http.ResponseWriter, r *http.Request) {
		var rule Rule
		if err := httpx.Decode(r, &rule); err != nil {
			httpx.WriteError(w, err)
			return
		}
		out, err := m.Add(r.Context(), rule)
		httpx.Reply(w, out, err)
	}))
	mux.HandleFunc("GET "+Base+"/ruleset", httpx.Guard(az, "services.read", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(m.Script()))
	}))
	mux.HandleFunc("GET "+Base+"/{id}", httpx.Guard(az, "services.read", func(w http.ResponseWriter, r *http.Request) {
		out, err := m.Get(r.PathValue("id"))
		httpx.Reply(w, out, err)
	}))
	mux.HandleFunc("DELETE "+Base+"/{id}", httpx.Guard(az, "services.write", func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, nil, m.Remove(r.Context(), r.PathValue("id")))
	}))
}
