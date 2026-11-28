package inventory

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Register mounts the REST API:
//
//	GET  /api/v1/devices/{id}/inventory           -> InventoryView
//	POST /api/v1/devices/{id}/inventory/identify  {session_id?} -> IdentifyResult
//	GET  /api/v1/devices/{id}/inventory/settings  -> DeviceSettings
//	PUT  /api/v1/devices/{id}/inventory/settings  DeviceSettings -> DeviceSettings
//	PUT  /api/v1/devices/{id}/inventory/{field}   {value?, locked?} -> contracts.Device
//	GET  /api/v1/sessions/{id}/vendor             -> VendorInfo (incl. hostname)
//	GET  /api/v1/adapters/{id}/identified         -> Identified (persisted passive identification)
//	GET  /api/v1/inventory/settings               -> {auto_create_devices}
//	PUT  /api/v1/inventory/settings               {auto_create_devices} -> same
func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/devices/{id}/inventory", s.hGet)
	mux.HandleFunc("POST /api/v1/devices/{id}/inventory/identify", s.hIdentify)
	mux.HandleFunc("GET /api/v1/devices/{id}/inventory/settings", s.hGetSettings)
	mux.HandleFunc("PUT /api/v1/devices/{id}/inventory/settings", s.hPutSettings)
	mux.HandleFunc("PUT /api/v1/devices/{id}/inventory/{field}", s.hPutField)
	mux.HandleFunc("GET /api/v1/sessions/{id}/vendor", s.hVendor)
	mux.HandleFunc("GET /api/v1/adapters/{id}/identified", s.hIdentified)
	mux.HandleFunc("GET /api/v1/inventory/settings", s.hGetGlobal)
	mux.HandleFunc("PUT /api/v1/inventory/settings", s.hPutGlobal)
}

// GlobalSettings are the server-wide inventory settings.
type GlobalSettings struct {
	// AutoCreateDevices lets fingerprinting create and link a device for an
	// adapter that has none (default true).
	AutoCreateDevices bool `json:"auto_create_devices"`
}

func (s *Service) hIdentified(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.IdentifiedFor(r.Context(), r.PathValue("id")))
}

func (s *Service) hGetGlobal(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, GlobalSettings{AutoCreateDevices: s.AutoCreateDevices(r.Context())})
}

func (s *Service) hPutGlobal(w http.ResponseWriter, r *http.Request) {
	var g GlobalSettings
	if err := decode(r, &g, false); err != nil {
		writeError(w, err)
		return
	}
	if err := s.SetAutoCreateDevices(r.Context(), g.AutoCreateDevices); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

const maxBody = 64 << 10

func decode(r *http.Request, out any, optional bool) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return contracts.Errf(contracts.ErrInvalid, "read body: "+err.Error())
	}
	if len(b) > maxBody {
		return contracts.Errf(contracts.ErrInvalid, "body too large")
	}
	if len(b) == 0 && optional {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return contracts.Errf(contracts.ErrInvalid, "invalid JSON: "+err.Error())
	}
	return nil
}

func statusFor(c contracts.ErrorCode) int {
	switch c {
	case contracts.ErrNotFound:
		return http.StatusNotFound
	case contracts.ErrInvalid:
		return http.StatusBadRequest
	case contracts.ErrConflict, contracts.ErrLocked, contracts.ErrTXDenied:
		return http.StatusConflict
	case contracts.ErrRiskBlocked, contracts.ErrForbidden:
		return http.StatusForbidden
	case contracts.ErrApprovalRequired:
		return http.StatusAccepted
	case contracts.ErrResourceLimit:
		return http.StatusTooManyRequests
	case contracts.ErrUnavailable:
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
	var ce *contracts.Error
	if !errors.As(err, &ce) {
		ce = contracts.Errf(contracts.ErrInternal, err.Error())
	}
	writeJSON(w, statusFor(ce.Code), map[string]any{"error": ce})
}

func principalOf(r *http.Request) contracts.Principal {
	return contracts.Principal{Name: "anonymous", Source: contracts.SourceREST, Remote: r.RemoteAddr}
}

func (s *Service) hGet(w http.ResponseWriter, r *http.Request) {
	v, err := s.Inventory(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Service) hIdentify(w http.ResponseWriter, r *http.Request) {
	var body struct {
		SessionID string `json:"session_id"`
	}
	if err := decode(r, &body, true); err != nil {
		writeError(w, err)
		return
	}
	res, err := s.Identify(r.Context(), r.PathValue("id"), body.SessionID)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Service) hGetSettings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.o.Devices.Get(r.Context(), id); err != nil {
		writeError(w, err)
		return
	}
	ds, err := s.DeviceSettings(r.Context(), id)
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ds)
}

func (s *Service) hPutSettings(w http.ResponseWriter, r *http.Request) {
	var ds DeviceSettings
	if err := decode(r, &ds, false); err != nil {
		writeError(w, err)
		return
	}
	if err := s.SetDeviceSettings(r.Context(), r.PathValue("id"), ds); err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ds)
}

func (s *Service) hPutField(w http.ResponseWriter, r *http.Request) {
	var u FieldUpdate
	if err := decode(r, &u, false); err != nil {
		writeError(w, err)
		return
	}
	dev, err := s.SetField(r.Context(), r.PathValue("id"), r.PathValue("field"), u, principalOf(r))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, dev)
}

func (s *Service) hVendor(w http.ResponseWriter, r *http.Request) {
	vi, err := s.VendorForContext(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, vi)
}
