package wifiap

import (
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// HTTP path prefixes.
const (
	Base          = "/agent/v1/services/wifiap"
	ServiceAPBase = "/agent/v1/services/service-ap"
)

// StartRequest is the body of POST /agent/v1/services/wifiap. The
// passphrase is used once and never stored or echoed.
type StartRequest struct {
	Spec
	Passphrase Secret `json:"passphrase"`
}

// SecretRequest is the body of POST .../{id}/secret.
type SecretRequest struct {
	Passphrase Secret `json:"passphrase"`
}

// ServiceAPRequest is the body of POST /agent/v1/services/service-ap.
type ServiceAPRequest struct {
	ServiceAPSpec
	Passphrase Secret `json:"passphrase"`
}

// Register mounts the AP endpoints on mux:
//
//	GET    /agent/v1/services/wifiap              -> Page<Status>
//	POST   /agent/v1/services/wifiap              StartRequest -> Status
//	GET    /agent/v1/services/wifiap/{id}         -> Status
//	DELETE /agent/v1/services/wifiap/{id}         -> 204
//	POST   /agent/v1/services/wifiap/{id}/secret  SecretRequest -> Status (needs_secret -> running)
//
// plus the AP profile endpoints under /agent/v1/services/wifiap/profiles
// (see profiles.go).
func (m *Manager) Register(mux *http.ServeMux, az httpx.Authorizer) {
	m.registerProfiles(mux, az)
	mux.HandleFunc("GET "+Base, httpx.Guard(az, "services.read", func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, contracts.Page[Status]{Items: m.List()}, nil)
	}))
	mux.HandleFunc("POST "+Base, httpx.Guard(az, "services.write", func(w http.ResponseWriter, r *http.Request) {
		var req StartRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		st, err := m.Start(r.Context(), req.Spec, string(req.Passphrase))
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("GET "+Base+"/{id}", httpx.Guard(az, "services.read", func(w http.ResponseWriter, r *http.Request) {
		st, err := m.Get(r.PathValue("id"))
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("DELETE "+Base+"/{id}", httpx.Guard(az, "services.write", func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, nil, m.Stop(r.Context(), r.PathValue("id")))
	}))
	mux.HandleFunc("POST "+Base+"/{id}/secret", httpx.Guard(az, "services.write", func(w http.ResponseWriter, r *http.Request) {
		var req SecretRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		st, err := m.ProvideSecret(r.Context(), r.PathValue("id"), string(req.Passphrase))
		httpx.Reply(w, st, err)
	}))
}

// Register mounts the service-AP endpoints on mux:
//
//	GET    /agent/v1/services/service-ap              -> Page<ServiceAPStatus>
//	POST   /agent/v1/services/service-ap              ServiceAPRequest -> ServiceAPStatus
//	GET    /agent/v1/services/service-ap/{id}         -> ServiceAPStatus
//	DELETE /agent/v1/services/service-ap/{id}         -> 204
//	POST   /agent/v1/services/service-ap/{id}/secret  SecretRequest -> ServiceAPStatus
func (m *ServiceAPs) Register(mux *http.ServeMux, az httpx.Authorizer) {
	mux.HandleFunc("GET "+ServiceAPBase, httpx.Guard(az, "services.read", func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, contracts.Page[ServiceAPStatus]{Items: m.List()}, nil)
	}))
	mux.HandleFunc("POST "+ServiceAPBase, httpx.Guard(az, "services.write", func(w http.ResponseWriter, r *http.Request) {
		var req ServiceAPRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		st, err := m.Start(r.Context(), req.ServiceAPSpec, string(req.Passphrase))
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("GET "+ServiceAPBase+"/{id}", httpx.Guard(az, "services.read", func(w http.ResponseWriter, r *http.Request) {
		st, err := m.Get(r.PathValue("id"))
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("DELETE "+ServiceAPBase+"/{id}", httpx.Guard(az, "services.write", func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, nil, m.Stop(r.Context(), r.PathValue("id")))
	}))
	mux.HandleFunc("POST "+ServiceAPBase+"/{id}/secret", httpx.Guard(az, "services.write", func(w http.ResponseWriter, r *http.Request) {
		var req SecretRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		st, err := m.ProvideSecret(r.Context(), r.PathValue("id"), string(req.Passphrase))
		httpx.Reply(w, st, err)
	}))
}
