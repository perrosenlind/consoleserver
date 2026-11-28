package agentclient

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
)

// Roaming mirrors GET /agent/v1/network/wifi/roaming: the Wi-Fi client
// roaming settings and the fallback access point the agent brings up when
// no known network is in range.
//
// The fallback AP serves the UI only when Enabled, Active and ServeUI are
// all true and APAddress parses; ServeAddr performs that check. ServeUI is
// the user's explicit opt-in to bind the web/REST/MCP listeners on the
// fallback AP address.
type Roaming struct {
	// Enabled: bring up a fallback AP when no known network is in range.
	Enabled bool `json:"enabled"`
	// ServeUI: the user opted in to serve web/api/mcp on the fallback AP.
	ServeUI bool `json:"serve_ui"`
	// Active: the fallback AP is up right now.
	Active bool `json:"active"`
	// APAddress is the fallback AP gateway address in CIDR form
	// (e.g. "192.0.2.1/24"; a bare address is accepted too).
	APAddress string `json:"ap_address,omitempty"`
	// Interface is the radio carrying the fallback AP.
	Interface string `json:"interface,omitempty"`
	// SSID of the fallback AP.
	SSID string `json:"ssid,omitempty"`
	// HasPassphrase and PassphraseRef describe the fallback AP secret; the
	// plaintext is never returned.
	HasPassphrase bool   `json:"has_passphrase,omitempty"`
	PassphraseRef string `json:"passphrase_ref,omitempty"`
}

// UnmarshalJSON accepts the flat shape above and the nested settings-UI
// shape {fallback:{enabled, serve_ui, ap_address|address_cidr, ...},
// status:{state:"fallback_ap"|..., ap_address?}}; flat fields win.
func (r *Roaming) UnmarshalJSON(b []byte) error {
	type flat Roaming
	type nested struct {
		Enabled     *bool  `json:"enabled"`
		ServeUI     *bool  `json:"serve_ui"`
		APAddress   string `json:"ap_address"`
		AddressCIDR string `json:"address_cidr"`
		Interface   string `json:"interface"`
		SSID        string `json:"ssid"`
	}
	var in struct {
		flat
		Fallback *nested `json:"fallback"`
		Status   *struct {
			State     string `json:"state"`
			APAddress string `json:"ap_address"`
		} `json:"status"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	*r = Roaming(in.flat)
	if f := in.Fallback; f != nil {
		if f.Enabled != nil && !r.Enabled {
			r.Enabled = *f.Enabled
		}
		if f.ServeUI != nil && !r.ServeUI {
			r.ServeUI = *f.ServeUI
		}
		r.APAddress = cmp.Or(r.APAddress, f.APAddress, f.AddressCIDR)
		r.Interface = cmp.Or(r.Interface, f.Interface)
		r.SSID = cmp.Or(r.SSID, f.SSID)
	}
	if s := in.Status; s != nil {
		r.Active = r.Active || s.State == "fallback_ap"
		r.APAddress = cmp.Or(r.APAddress, s.APAddress)
	}
	return nil
}

// ServeAddr returns the address to bind an extra UI listener on, when the
// fallback AP is up and the user opted in.
func (r Roaming) ServeAddr() (netip.Addr, bool) {
	if !r.Active {
		return netip.Addr{}, false
	}
	return r.apHost()
}

// apHost returns the AP's own address when the user opted in and an
// address is configured (the AP need not be up yet).
func (r Roaming) apHost() (netip.Addr, bool) {
	if !r.Enabled || !r.ServeUI || r.APAddress == "" {
		return netip.Addr{}, false
	}
	if p, err := netip.ParsePrefix(r.APAddress); err == nil {
		return p.Addr(), true
	}
	if a, err := netip.ParseAddr(r.APAddress); err == nil {
		return a, true
	}
	return netip.Addr{}, false
}

// FallbackAPHost implements wiring.FallbackAP: host is the fallback AP's
// own IP and ok is true when roaming is enabled, the user opted in
// (serve_ui) and an AP address is configured. It does not require the AP
// to be up (the listener binds with IP_FREEBIND / retry).
func (c *Client) FallbackAPHost(ctx context.Context) (host string, ok bool, err error) {
	r, err := c.WifiRoaming(ctx)
	if err != nil {
		return "", false, err
	}
	a, ok := r.apHost()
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
