package server

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// TLSMode selects how a public listener terminates TLS (§34).
type TLSMode string

const (
	TLSSelfSigned TLSMode = "self-signed" // generated and persisted in the state dir
	TLSUploaded   TLSMode = "uploaded"    // operator-provided cert/key files
	TLSPlain      TLSMode = "plain"       // no TLS: loopback only
	TLSACME       TLSMode = "acme"        // later milestone (M6); rejected for now
)

// Listener is one explicitly configured public listener
// (csd.yaml app.listeners[]).
type Listener struct {
	Service  string  `json:"service" yaml:"service"` // "web" (all of web UI, /api/v1, /mcp)
	Address  string  `json:"address" yaml:"address"` // host:port, host must be explicit
	TLS      TLSMode `json:"tls" yaml:"tls"`
	CertFile string  `json:"cert_file,omitempty" yaml:"cert_file,omitempty"` // uploaded
	KeyFile  string  `json:"key_file,omitempty" yaml:"key_file,omitempty"`   // uploaded
	// AllowAny permits a wildcard host for this listener only.
	AllowAny bool `json:"allow_any,omitempty" yaml:"allow_any,omitempty"`
}

// Host returns the listener's host part.
func (l Listener) Host() string {
	h, _, _ := net.SplitHostPort(l.Address)
	return h
}

// IsWildcard reports whether host binds all interfaces.
func IsWildcard(host string) bool {
	if host == "" || host == "*" {
		return true
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsUnspecified()
	}
	return false
}

// IsLoopback reports whether host is a loopback address or "localhost".
func IsLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// ParseListen parses a --listen flag value:
//
//	host:port[,tls=self-signed|uploaded|plain][,cert=FILE][,key=FILE][,service=NAME]
//
// The default TLS mode is self-signed.
func ParseListen(s string) (Listener, error) {
	parts := strings.Split(s, ",")
	l := Listener{Service: "web", Address: strings.TrimSpace(parts[0]), TLS: TLSSelfSigned}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || v == "" {
			return l, fmt.Errorf("listen %q: option %q must be key=value", s, p)
		}
		switch k {
		case "tls":
			l.TLS = TLSMode(v)
		case "cert":
			l.CertFile = v
		case "key":
			l.KeyFile = v
		case "service":
			l.Service = v
		default:
			return l, fmt.Errorf("listen %q: unknown option %q", s, k)
		}
	}
	return l, nil
}

// ValidateListeners enforces the exposure rules (§33, §90, ADR-006):
//   - at least one listener; addresses are explicit host:port
//   - wildcard binds (0.0.0.0, ::, empty host) only with allowWildcard
//   - plain HTTP only on loopback
//   - uploaded needs cert and key; acme is not available yet
//   - no duplicate addresses
func ValidateListeners(ls []Listener, allowWildcard bool) error {
	if len(ls) == 0 {
		return errors.New("no listeners configured: refusing to guess an interface (configure app.listeners or --listen)")
	}
	seen := map[string]bool{}
	for _, l := range ls {
		host, port, err := net.SplitHostPort(l.Address)
		if err != nil {
			return fmt.Errorf("listener %q: address must be host:port: %v", l.Address, err)
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 0 || n > 65535 {
			return fmt.Errorf("listener %q: invalid port", l.Address)
		}
		if IsWildcard(host) && !allowWildcard && !l.AllowAny {
			return fmt.Errorf("listener %q: binding all interfaces is refused unless explicitly allowed (--allow-wildcard); bind the management interface address instead", l.Address)
		}
		if strings.ContainsAny(host, " /") {
			return fmt.Errorf("listener %q: invalid host", l.Address)
		}
		switch l.Service {
		case "", ServiceWeb, ServiceAPI, ServiceMCP:
		default:
			return fmt.Errorf("listener %q: unknown service %q (web|api|mcp)", l.Address, l.Service)
		}
		switch l.TLS {
		case TLSSelfSigned:
		case TLSUploaded:
			if l.CertFile == "" || l.KeyFile == "" {
				return fmt.Errorf("listener %q: tls=uploaded requires cert and key files", l.Address)
			}
		case TLSPlain:
			if !IsLoopback(host) {
				return fmt.Errorf("listener %q: plain HTTP is only allowed on loopback addresses", l.Address)
			}
		case TLSACME:
			// Valid only with a TLSProvider supplied in Config.Providers
			// (checked by New); the ACME client lives elsewhere.
		default:
			return fmt.Errorf("listener %q: unknown tls mode %q (self-signed|uploaded|plain)", l.Address, l.TLS)
		}
		key := strings.ToLower(l.Address)
		if seen[key] {
			return fmt.Errorf("listener %q configured twice", l.Address)
		}
		seen[key] = true
	}
	return nil
}
