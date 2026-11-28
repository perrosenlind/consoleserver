package server

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// coveredByWildcard reports whether l is an IPv4 wildcard listener
// (0.0.0.0) made redundant by a dual-stack IPv6 wildcard listener ([::] or
// an empty host) on the same port and for the same service. On Linux a
// [::] socket is dual-stack, so binding both fails with "address already in
// use". Design choice: skip the IPv4 bind (rather than setting IPV6_V6ONLY,
// which would make a lone [::] listener IPv6-only). The result does not
// depend on the order of the listeners in the config.
func coveredByWildcard(l Listener, all []Listener) (Listener, bool) {
	host, port, err := net.SplitHostPort(l.Address)
	if err != nil {
		return Listener{}, false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !ip.Is4() || !ip.IsUnspecified() {
		return Listener{}, false
	}
	for _, o := range all {
		oh, op, err := net.SplitHostPort(o.Address)
		if err != nil || op != port || o.Address == l.Address {
			continue
		}
		if o.Service != l.Service && !(isWebService(o.Service) && isWebService(l.Service)) {
			continue
		}
		if oh == "" {
			return o, true
		}
		if oip, err := netip.ParseAddr(oh); err == nil && oip.Is6() && oip.IsUnspecified() {
			return o, true
		}
	}
	return Listener{}, false
}

func isWebService(s string) bool { return s == "" || s == ServiceWeb }

// checkable returns the listener's IP when it names one specific
// non-loopback address (the only kind that can go missing from the host).
func checkable(l Listener) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(l.Host())
	if err != nil || ip.IsUnspecified() || ip.IsLoopback() {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// checkAddresses compares the specific listener addresses with the local
// interface addresses, logs changes at WARN and records the missing ones
// for MissingAddresses. It does nothing when the interface list cannot be
// read.
func (s *Server) checkAddresses() {
	s.mu.Lock()
	ls := append([]Listener(nil), s.active...)
	for _, d := range s.dyn {
		ls = append(ls, d.l)
	}
	s.mu.Unlock()
	s.checkListeners(ls)
}

// checkListeners is checkAddresses for an explicit listener set (Start
// calls it while holding s.mu).
func (s *Server) checkListeners(ls []Listener) {
	addrs, err := s.cfg.InterfaceAddrs()
	if err != nil {
		s.log.Debug("interface addresses unavailable", "err", err)
		return
	}
	have := map[netip.Addr]bool{}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				have[ip.Unmap()] = true
			}
		}
	}
	now := map[string]bool{}
	for _, l := range ls {
		if ip, ok := checkable(l); ok && !have[ip] {
			now[l.Address] = true
		}
	}
	s.missMu.Lock()
	prev := s.missing
	s.missing = now
	s.missMu.Unlock()
	for a := range now {
		if !prev[a] {
			s.log.Warn("listener address is not assigned to any local interface; the GUI may be unreachable until it returns (consider a wildcard listener [::]:PORT with allow_any)", "address", a)
		}
	}
	for a := range prev {
		if !now[a] {
			s.log.Info("listener address is assigned again", "address", a)
		}
	}
}

// MissingAddresses returns the configured listener addresses that are not
// assigned to any local interface (sorted). The listeners stay bound
// (IP_FREEBIND) and start answering when the address returns.
func (s *Server) MissingAddresses() []string {
	s.missMu.Lock()
	defer s.missMu.Unlock()
	out := make([]string, 0, len(s.missing))
	for a := range s.missing {
		out = append(out, a)
	}
	slices.Sort(out)
	return out
}

// ListenerIssues describes MissingAddresses for the health view; it is
// empty when everything is fine. Each entry is "listener_address_missing: ADDR".
func (s *Server) ListenerIssues() []string {
	m := s.MissingAddresses()
	for i := range m {
		m[i] = "listener_address_missing: " + m[i]
	}
	return m
}

// monitor periodically re-checks the listener addresses and refreshes the
// self-signed certificate SANs until ctx ends.
func (s *Server) monitor(ctx context.Context) {
	t := time.NewTicker(s.cfg.AddrCheckInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.checkAddresses()
			s.refreshCert()
		}
	}
}

// refreshCert regenerates the self-signed certificate when a wildcard
// listener is served and the current interface addresses are no longer all
// covered (e.g. after roaming to another network).
func (s *Server) refreshCert() {
	if s.selfSigned == nil {
		return
	}
	var wild bool
	var all []Listener
	for _, l := range s.active {
		if l.TLS == TLSSelfSigned {
			all = append(all, l)
			wild = wild || IsWildcard(l.Host())
		}
	}
	if !wild {
		return
	}
	hosts := sanHosts(all, s.cfg.InterfaceAddrs)
	gen, err := s.selfSigned.SetHosts(hosts)
	if err != nil {
		s.log.Warn("self-signed certificate refresh failed", "err", err)
		return
	}
	if gen {
		s.log.Info("regenerated self-signed certificate for new interface addresses", "hosts", strings.Join(hosts, ","))
	}
}
