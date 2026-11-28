package wificlient

import (
	"context"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/wifiap"
)

// FallbackServiceAPID is the service-AP id of the offline fallback; its
// hostapd instance is "sap-csd-fallback".
const FallbackServiceAPID = "csd-fallback"

// WifiAPFallback implements APInfo and Fallback over the wifiap managers.
type WifiAPFallback struct {
	AP        *wifiap.Manager
	ServiceAP *wifiap.ServiceAPs
}

// NewWifiAPFallback returns the adapter (both managers required).
func NewWifiAPFallback(ap *wifiap.Manager, sap *wifiap.ServiceAPs) *WifiAPFallback {
	return &WifiAPFallback{AP: ap, ServiceAP: sap}
}

// RadioAP implements APInfo.
func (w *WifiAPFallback) RadioAP(iface string) string { return w.AP.RadioAP(iface) }

// APID implements Fallback.
func (w *WifiAPFallback) APID() string { return wifiap.ServiceAPSpec{ID: FallbackServiceAPID}.SubID() }

func (w *WifiAPFallback) spec(cfg FallbackConfig, apIface string) (wifiap.ServiceAPSpec, error) {
	ap, err := w.AP.ProfileSpec(cfg.APProfile)
	if err != nil {
		return wifiap.ServiceAPSpec{}, err
	}
	ap.Interface = apIface
	// The fallback only runs while no client network is connected on this
	// radio, so no management session can run over it.
	ap.ConfirmManagement = true
	return wifiap.ServiceAPSpec{ID: FallbackServiceAPID, AP: ap, Address: cfg.Address,
		RangeStart: cfg.RangeStart, RangeEnd: cfg.RangeEnd, Persistent: false}, nil
}

// Validate implements Fallback.
func (w *WifiAPFallback) Validate(cfg FallbackConfig) error {
	_, err := w.spec(cfg, cfg.Interface)
	return err
}

// Start implements Fallback.
func (w *WifiAPFallback) Start(ctx context.Context, cfg FallbackConfig, apIface, passphrase string) error {
	s, err := w.spec(cfg, apIface)
	if err != nil {
		return err
	}
	_, err = w.ServiceAP.Start(ctx, s, passphrase)
	return err
}

// Stop implements Fallback.
func (w *WifiAPFallback) Stop(ctx context.Context) error {
	return w.ServiceAP.Stop(ctx, FallbackServiceAPID)
}
