package settingsapi

import (
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/server"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// Serial-over-IP protocols.
const (
	SoIPRaw        = "raw"
	SoIPRFC2217    = "rfc2217"
	MaxSoIPClients = 32
)

// SerialOverIP is an adapter's serial-over-IP (raw TCP / RFC 2217) config,
// persisted under SoIPKey(adapter id).
type SerialOverIP struct {
	Enabled     bool   `json:"enabled"`
	Protocol    string `json:"protocol"`
	BindAddress string `json:"bind_address"`
	Port        int    `json:"port"`
	MaxClients  int    `json:"max_clients"`
	AllowAny    bool   `json:"allow_any,omitempty"`
}

// Validate checks a serial-over-IP config. A disabled config may leave
// bind_address and port empty; whatever is set is still validated.
func (s SerialOverIP) Validate() error {
	switch s.Protocol {
	case SoIPRaw, SoIPRFC2217:
	default:
		return restx.InvalidField("protocol", "must be raw or rfc2217")
	}
	if s.MaxClients < 1 || s.MaxClients > MaxSoIPClients {
		return restx.InvalidField("max_clients", "must be 1..32")
	}
	if s.Enabled || s.Port != 0 {
		if s.Port < 1 || s.Port > 65535 {
			return restx.InvalidField("port", "must be 1..65535")
		}
	}
	if s.Enabled || s.BindAddress != "" {
		h := strings.TrimSuffix(strings.TrimPrefix(s.BindAddress, "["), "]")
		switch {
		case s.BindAddress == "":
			return restx.InvalidField("bind_address", "required when enabled")
		case strings.Contains(h, ":") && !isIPLiteral(h):
			return restx.InvalidField("bind_address", "must be a host without port")
		case server.IsWildcard(h) && !s.AllowAny:
			return restx.InvalidField("bind_address", "binding all interfaces requires allow_any")
		case !server.IsWildcard(h) && !validHost(h):
			return restx.InvalidField("bind_address", "invalid host")
		}
	}
	return nil
}

// endpoint is the normalised bind host:port used for conflict detection.
func (s SerialOverIP) endpoint() string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(s.BindAddress, "["), "]"))
	if ip, err := netip.ParseAddr(h); err == nil {
		h = ip.Unmap().String()
	}
	return net.JoinHostPort(h, strconv.Itoa(s.Port))
}

func (s SerialOverIP) conflicts(o SerialOverIP) bool {
	if !s.Enabled || !o.Enabled || s.Port != o.Port {
		return false
	}
	h1, h2 := strings.Trim(s.BindAddress, "[]"), strings.Trim(o.BindAddress, "[]")
	return server.IsWildcard(h1) || server.IsWildcard(h2) || s.endpoint() == o.endpoint()
}

func isIPLiteral(h string) bool {
	_, err := netip.ParseAddr(h)
	return err == nil
}

func defaultSoIP() SerialOverIP { return SerialOverIP{Protocol: SoIPRaw, MaxClients: 1} }

// adapterExists writes the error and returns false when id is unknown.
func (h *Handler) adapterExists(w http.ResponseWriter, r *http.Request, id string) bool {
	if _, err := h.d.Adapters.GetAdapter(r.Context(), id); err != nil {
		if db.IsNotFound(err) {
			restx.WriteError(w, restx.NotFound("adapter", id))
		} else {
			restx.WriteError(w, err)
		}
		return false
	}
	return true
}

func (h *Handler) getSoIP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !h.allow(w, r, "adapters.read", "adapter:"+id) || !h.adapterExists(w, r, id) {
		return
	}
	s := defaultSoIP()
	if _, err := h.getSetting(r.Context(), SoIPKey(id), &s); err != nil {
		restx.WriteError(w, err)
		return
	}
	restx.WriteJSON(w, http.StatusOK, s)
}

func (h *Handler) putSoIP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !h.allow(w, r, "adapters.update", "adapter:"+id) {
		return
	}
	var s SerialOverIP
	if !restx.Decode(w, r, &s, false) {
		return
	}
	if err := s.Validate(); err != nil {
		restx.WriteError(w, err)
		return
	}
	if !h.adapterExists(w, r, id) {
		return
	}
	ctx := r.Context()
	h.smu.Lock()
	defer h.smu.Unlock()
	if s.Enabled {
		all, err := h.d.DB.Settings().All(ctx)
		if err != nil {
			restx.WriteError(w, err)
			return
		}
		for k, raw := range all {
			other, ok := strings.CutPrefix(k, soipKeyPrefix)
			if !ok || !strings.HasSuffix(other, soipKeySuffix) || k == SoIPKey(id) {
				continue
			}
			o := defaultSoIP()
			if err := json.Unmarshal(raw, &o); err != nil {
				continue
			}
			if s.conflicts(o) {
				restx.WriteError(w, &contracts.Error{Code: contracts.ErrConflict, Message: "port already used by another adapter's serial-over-IP",
					Details: map[string]any{"adapter_id": strings.TrimSuffix(other, soipKeySuffix)}})
				return
			}
		}
	}
	if err := h.d.DB.Settings().Set(ctx, SoIPKey(id), s); err != nil {
		restx.WriteError(w, err)
		return
	}
	reload := "not_supported"
	if h.d.SoIPReloader != nil {
		if err := h.d.SoIPReloader.ReloadSerialOverIP(ctx); err != nil {
			h.log.Warn("broker serial-over-IP reload failed", "adapter_id", id, "err", err)
			reload = "failed"
		} else {
			reload = "ok"
		}
	}
	h.log.Info("serial-over-IP updated", "adapter_id", id, "enabled", s.Enabled, "broker_reload", reload)
	restx.WriteJSON(w, http.StatusOK, struct {
		SerialOverIP
		BrokerReload string `json:"broker_reload"`
	}{s, reload})
}
