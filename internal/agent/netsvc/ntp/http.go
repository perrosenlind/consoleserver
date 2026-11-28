package ntp

import (
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// TimezoneRequest is the body of PUT /agent/v1/services/ntp/timezone.
type TimezoneRequest struct {
	Timezone string `json:"timezone"`
}

// Register mounts the NTP endpoints:
//
//	GET /agent/v1/services/ntp           -> Status
//	PUT /agent/v1/services/ntp/config    Config -> Status
//	PUT /agent/v1/services/ntp/timezone  TimezoneRequest -> {"timezone"}
func (m *Manager) Register(mux *http.ServeMux, az httpx.Authorizer) {
	mux.HandleFunc("GET /agent/v1/services/ntp", httpx.Guard(az, "services.read", func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, m.Status(r.Context()), nil)
	}))
	mux.HandleFunc("PUT /agent/v1/services/ntp/config", httpx.Guard(az, "services.write", func(w http.ResponseWriter, r *http.Request) {
		var c Config
		if err := httpx.Decode(r, &c); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := m.Apply(r.Context(), c); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.Reply(w, m.Status(r.Context()), nil)
	}))
	mux.HandleFunc("PUT /agent/v1/services/ntp/timezone", httpx.Guard(az, "services.write", func(w http.ResponseWriter, r *http.Request) {
		var req TimezoneRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if req.Timezone == "" {
			httpx.WriteError(w, contracts.Errf(contracts.ErrInvalid, "timezone is required"))
			return
		}
		err := m.SetTimezone(r.Context(), req.Timezone)
		httpx.Reply(w, req, err)
	}))
}
