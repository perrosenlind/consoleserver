package agentclient

import (
	"context"
	"net/http"
	"net/netip"
)

// RoamingFallback mirrors wificlient.FallbackConfig (the offline fallback
// AP configuration of GET/PUT /agent/v1/network/wifi/roaming).
type RoamingFallback struct {
	Enabled       bool   `json:"enabled"`
	Interface     string `json:"interface,omitempty"`
	APProfile     string `json:"ap_profile,omitempty"` // wifiap profile id
	Address       string `json:"address,omitempty"`    // gateway CIDR, e.g. 192.0.2.1/24
	RangeStart    string `json:"range_start,omitempty"`
	RangeEnd      string `json:"range_end,omitempty"`
	After         string `json:"after,omitempty"`
	RetryInterval string `json:"retry_interval,omitempty"`
	ClientWindow  string `json:"client_window,omitempty"`
	// ServeUI is the app-side opt-in to serve web/REST/MCP on the fallback
	// AP address. The agent has no such field (and rejects it); netapi
	// keeps it in its own store and adds it to the responses it relays.
	ServeUI bool `json:"serve_ui,omitempty"`
}

// RoamingConfig mirrors wificlient.RoamingConfig.
type RoamingConfig struct {
	Fallback RoamingFallback `json:"fallback"`
}

// Roaming mirrors wificlient.RoamingStatus (GET /agent/v1/network/wifi/roaming).
type Roaming struct {
	Config          RoamingConfig `json:"config"`
	HasAPPassphrase bool          `json:"has_ap_passphrase"`
	Phase           string        `json:"phase"` // disabled | client | ap | probe | suspended
	Connected       bool          `json:"connected"`
	ActiveProfile   string        `json:"active_profile,omitempty"`
	// FallbackActive: the fallback AP is up; FallbackAddress (set only
	// while active) is its gateway address in CIDR form.
	FallbackActive    bool   `json:"fallback_active"`
	FallbackInterface string `json:"fallback_interface,omitempty"`
	FallbackAddress   string `json:"fallback_address,omitempty"`
	Concurrent        bool   `json:"concurrent_ap_station"`
	WouldWin          string `json:"would_win,omitempty"`
	LastError         string `json:"last_error,omitempty"`
}

// APHost returns the fallback AP's own IP: status.fallback_address while
// the AP is up, else the configured config.fallback.address. ok is false
// when the fallback is disabled or no address parses. It does not look at
// the serve_ui opt-in (see netapi.Handler.FallbackAPHost).
func (r Roaming) APHost() (netip.Addr, bool) {
	if !r.Config.Fallback.Enabled {
		return netip.Addr{}, false
	}
	for _, s := range []string{r.FallbackAddress, r.Config.Fallback.Address} {
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			return p.Addr(), true
		}
		if a, err := netip.ParseAddr(s); err == nil {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// FallbackAPHost implements wiring.FallbackAP from the agent's view alone:
// ok only when the fallback is enabled, an address is known and
// config.fallback.serve_ui is true. The real agent never reports serve_ui
// (the opt-in is app-side), so this is never ok against it — fail-safe, no
// extra listener. Deprecated: wire netapi.Handler.FallbackAPHost, which
// combines this with the app-side FallbackUIStore.
func (c *Client) FallbackAPHost(ctx context.Context) (host string, ok bool, err error) {
	r, err := c.WifiRoaming(ctx)
	if err != nil || !r.Config.Fallback.ServeUI {
		return "", false, err
	}
	a, ok := r.APHost()
	if !ok {
		return "", false, nil
	}
	return a.String(), true, nil
}

// WifiRoaming returns the agent's Wi-Fi roaming / fallback AP state.
func (c *Client) WifiRoaming(ctx context.Context) (Roaming, error) {
	var r Roaming
	err := c.do(ctx, c.hc, http.MethodGet, "/agent/v1/network/wifi/roaming", nil, nil, &r)
	return r, err
}
