package server

import (
	"net/http"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// PeerIdentity returns the component identity of the mTLS client: the name in
// a "spiffe://csd/<name>" URI SAN, else the certificate CN. Empty if the
// request carries no verified client certificate.
func PeerIdentity(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	c := r.TLS.PeerCertificates[0]
	for _, u := range c.URIs {
		if u.Scheme == "spiffe" && u.Host == "csd" {
			if n := strings.Trim(u.Path, "/"); n != "" && !strings.Contains(n, "/") {
				return n
			}
		}
	}
	return c.Subject.CommonName
}

// allowed maps identities to permitted path prefixes under /agent/v1
// (docs/02-interfaces.md §7).
var allowed = map[string][]string{
	"broker":   {"/agent/v1/serial/", "/agent/v1/pty", "/agent/v1/usb/", "/agent/v1/events", "/agent/v1/health"},
	"app":      {"/agent/v1/usb/topology", "/agent/v1/usb/identify", "/agent/v1/network/", "/agent/v1/services/", "/agent/v1/pcap/", "/agent/v1/system/", "/agent/v1/health", "/agent/v1/events"},
	"recovery": {"/agent/v1/system/", "/agent/v1/health"},
	"csdctl":   {"/agent/v1/pki/", "/agent/v1/system/"},
}

// IdentityAuthorizer authorizes requests by mTLS peer identity using the
// component authorization matrix. It is an interim implementation until the
// shared PKI/authz package is wired in.
func IdentityAuthorizer() Authorizer {
	return func(r *http.Request) error {
		id := PeerIdentity(r)
		if id == "" {
			return contracts.Errf(contracts.ErrForbidden, "client certificate required")
		}
		p := r.URL.Path
		for _, pre := range allowed[id] {
			if p == strings.TrimSuffix(pre, "/") || strings.HasPrefix(p, pre) {
				if !strings.HasSuffix(pre, "/") && len(p) > len(pre) && p[len(pre)] != '/' {
					continue // "/agent/v1/pty" must not match "/agent/v1/ptyx"
				}
				return nil
			}
		}
		return contracts.Errf(contracts.ErrForbidden, "identity "+id+" may not access "+p)
	}
}
