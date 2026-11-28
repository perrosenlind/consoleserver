package wiring

import (
	"fmt"

	"github.com/perrosenlind/consoleserver/internal/app/server"
	"github.com/perrosenlind/consoleserver/internal/config"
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
