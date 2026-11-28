package pki

import (
	"context"
	"net/http"
	"path"
	"slices"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/obs"
)

// IdentityFromRequest returns the component identity of the verified mTLS
// client certificate. Only verified chains are trusted, so it returns false
// for plain HTTP, missing or unverified client certificates.
func IdentityFromRequest(r *http.Request) (string, bool) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return "", false
	}
	return IdentityFromCert(r.TLS.VerifiedChains[0][0])
}

// Rule allows Identities to call paths under Prefix. Prefixes match on
// path-segment boundaries: "/agent/v1/usb" matches "/agent/v1/usb" and
// "/agent/v1/usb/x" but not "/agent/v1/usbx".
type Rule struct {
	Prefix     string
	Identities []string
}

// Matrix is an authorization matrix. The most specific (longest) matching
// prefix decides; no match means deny.
type Matrix []Rule

func prefixMatch(p, prefix string) bool {
	prefix = strings.TrimSuffix(prefix, "/")
	return p == prefix || strings.HasPrefix(p, prefix+"/") || prefix == ""
}

// Allowed reports whether identity may access urlPath.
func (m Matrix) Allowed(urlPath, identity string) bool {
	p := path.Clean("/" + urlPath)
	best := -1
	var ids []string
	for _, rule := range m {
		if prefixMatch(p, rule.Prefix) && len(rule.Prefix) > best {
			best, ids = len(rule.Prefix), rule.Identities
		}
	}
	return best >= 0 && slices.Contains(ids, identity)
}

type identityKey struct{}

// IdentityFromContext returns the identity stored by Authorize.
func IdentityFromContext(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(identityKey{}).(string)
	return id, ok
}

// Authorize wraps next so that only identities allowed by m reach it. Denied
// requests get 403 with the contracts.Error envelope (code forbidden). The
// identity is available to next via IdentityFromContext.
func Authorize(m Matrix, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := IdentityFromRequest(r)
		if !ok {
			obs.WriteError(w, http.StatusForbidden, contracts.Errf(contracts.ErrForbidden, "client certificate identity required"))
			return
		}
		if !m.Allowed(r.URL.Path, id) {
			e := contracts.Errf(contracts.ErrForbidden, "identity "+id+" may not access "+r.URL.Path)
			e.Details = map[string]any{"identity": id}
			obs.WriteError(w, http.StatusForbidden, e)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, id)))
	})
}

// AgentMatrix is the host agent's authorization matrix (docs/02-interfaces.md
// §7). In addition to §7, /agent/v1/pki/renew and /agent/v1/pki/crl are open
// to every component so each can renew its own certificate and fetch the CRL.
func AgentMatrix() Matrix {
	b, a, rc, c := IdentityBroker, IdentityApp, IdentityRecovery, IdentityCSDCtl
	return Matrix{
		{"/agent/v1/serial", []string{b}},
		{"/agent/v1/pty", []string{b}},
		{"/agent/v1/usb", []string{b}},
		{"/agent/v1/usb/topology", []string{b, a}},
		{"/agent/v1/usb/identify", []string{b, a}},
		{"/agent/v1/events", []string{b, a}},
		{"/agent/v1/health", []string{b, a, rc}},
		{"/agent/v1/network", []string{a}},
		{"/agent/v1/services", []string{a}},
		{"/agent/v1/pcap", []string{a}},
		{"/agent/v1/system", []string{a, rc, c}},
		{"/agent/v1/pki", []string{c}},
		{"/agent/v1/pki/renew", AllIdentities},
		{"/agent/v1/pki/crl", AllIdentities},
	}
}

// BrokerMatrix is the broker's authorization matrix: only app.
func BrokerMatrix() Matrix {
	return Matrix{{"/broker/v1", []string{IdentityApp}}}
}
