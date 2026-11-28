package wiring

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/server"
	"github.com/perrosenlind/consoleserver/internal/config"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// MapListener converts a csd.yaml listener to the server's listener.
// TLS modes: self-signed → self-signed, file → uploaded, none → plain
// (loopback only, enforced by server.ValidateListeners), acme → acme
// (needs a provider). Service defaults to web.
func MapListener(l config.Listener) (server.Listener, error) {
	sl := server.Listener{Service: l.Service, Address: l.Address, CertFile: l.CertFile, KeyFile: l.KeyFile, AllowAny: l.AllowAny}
	if sl.Service == "" {
		sl.Service = server.ServiceWeb
	}
	switch l.TLS {
	case "", config.TLSSelfSigned:
		sl.TLS = server.TLSSelfSigned
	case config.TLSFile, "uploaded":
		sl.TLS = server.TLSUploaded
	case config.TLSNone, "plain":
		sl.TLS = server.TLSPlain
	case config.TLSACME:
		sl.TLS = server.TLSACME
	default:
		return sl, fmt.Errorf("listener %s: unknown tls mode %q", l.Address, l.TLS)
	}
	return sl, nil
}

// MapListeners converts all listeners.
func MapListeners(ls []config.Listener) ([]server.Listener, error) {
	out := make([]server.Listener, 0, len(ls))
	for _, l := range ls {
		sl, err := MapListener(l)
		if err != nil {
			return nil, err
		}
		out = append(out, sl)
	}
	return out, nil
}

// storedListener is the settingsapi listener shape persisted under
// "app.listeners" ({service, address, tls, allow_any}).
type storedListener struct {
	Service  string `json:"service"`
	Address  string `json:"address"`
	TLS      string `json:"tls"`
	AllowAny bool   `json:"allow_any"`
}

// StoredListeners returns listeners saved through PUT
// /api/v1/settings/listeners, if any. They take effect at the next start
// (csd-app has no live re-bind). A stored set that does not validate is
// ignored with a warning so a bad change can never lock out the UI.
func StoredListeners(ctx context.Context, d *db.DB, uploadedCert, uploadedKey string, log *slog.Logger) ([]server.Listener, bool) {
	var stored []storedListener
	if err := d.Settings().Get(ctx, "app.listeners", &stored); err != nil || len(stored) == 0 {
		return nil, false
	}
	out := make([]server.Listener, 0, len(stored))
	for _, s := range stored {
		sl := server.Listener{Service: s.Service, Address: s.Address, TLS: server.TLSMode(s.TLS), AllowAny: s.AllowAny}
		if sl.Service == "" {
			sl.Service = server.ServiceWeb
		}
		if sl.TLS == server.TLSUploaded {
			sl.CertFile, sl.KeyFile = uploadedCert, uploadedKey
		}
		out = append(out, sl)
	}
	if err := server.ValidateListeners(out, false); err != nil {
		log.Warn("ignoring stored listeners (invalid); using csd.yaml", "err", err)
		return nil, false
	}
	return out, true
}

// marshalString is a tiny helper for diagnostics output.
func marshalString(v any) string {
	b, _ := json.Marshal(v)
	return strings.TrimSpace(string(b))
}
