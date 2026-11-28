package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sort"
	"time"
)

// MaxDynamicListeners bounds listeners added at runtime.
const MaxDynamicListeners = 8

type dynListener struct {
	l   Listener
	srv *http.Server
}

// AddListener binds an additional listener while the server runs (e.g. the
// Wi-Fi fallback AP address when the operator opted in). The address must
// pass the same exposure rules as configured listeners. TLS uses the
// provider registered for the address, else the provider of the first
// configured TLS listener (the same certificate; browsers may warn about
// the SAN). Binding retries / uses IP_FREEBIND like Start, so the address
// may come up shortly after. Adding an address that is already served is a
// no-op.
func (s *Server) AddListener(ctx context.Context, l Listener) error {
	if l.Service == "" {
		l.Service = ServiceWeb
	}
	if err := ValidateListeners([]Listener{l}, s.cfg.AllowWildcard); err != nil {
		return err
	}
	s.mu.Lock()
	if s.base == nil {
		s.mu.Unlock()
		return errors.New("server not started")
	}
	for _, c := range s.cfg.Listeners {
		if c.Address == l.Address {
			s.mu.Unlock()
			return nil
		}
	}
	if _, ok := s.dyn[l.Address]; ok {
		s.mu.Unlock()
		return nil
	}
	if len(s.dyn) >= MaxDynamicListeners {
		s.mu.Unlock()
		return fmt.Errorf("at most %d runtime listeners", MaxDynamicListeners)
	}
	var p TLSProvider
	if l.TLS != TLSPlain {
		p = s.cfg.Providers[l.Address]
		if p == nil {
			for _, c := range s.cfg.Listeners {
				if q := s.cfg.Providers[c.Address]; q != nil {
					p = q
					break
				}
			}
		}
		if p == nil {
			s.mu.Unlock()
			return fmt.Errorf("listener %s: no TLS certificate available", l.Address)
		}
	}
	base := s.base
	s.mu.Unlock()

	ln, err := s.bind(ctx, l.Address)
	if err != nil {
		return fmt.Errorf("bind %s: %w", l.Address, err)
	}
	srv := &http.Server{
		Handler:           serviceFilter(l.Service, s.handler),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return base },
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelDebug),
	}
	if p != nil {
		srv.TLSConfig = ServerTLSConfig(p)
		ln = tls.NewListener(ln, srv.TLSConfig)
	}
	s.mu.Lock()
	if s.dyn == nil {
		s.dyn = map[string]*dynListener{}
	}
	if _, dup := s.dyn[l.Address]; dup || s.base == nil {
		s.mu.Unlock()
		ln.Close()
		return nil
	}
	s.dyn[l.Address] = &dynListener{l: l, srv: srv}
	s.mu.Unlock()
	s.log.Info("runtime listener added", "address", ln.Addr().String(), "service", l.Service, "tls", string(l.TLS))
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.Warn("runtime listener stopped", "address", l.Address, "err", err)
		}
	}()
	return nil
}

// RemoveListener closes a runtime listener (immediately: open connections
// on it are dropped, which is safe even from a request served on it).
// Removing an unknown address is a no-op.
func (s *Server) RemoveListener(address string) {
	s.mu.Lock()
	d := s.dyn[address]
	delete(s.dyn, address)
	s.mu.Unlock()
	if d != nil {
		_ = d.srv.Close()
		s.log.Info("runtime listener removed", "address", address)
	}
}

// DynamicListeners lists the runtime listener addresses (sorted).
func (s *Server) DynamicListeners() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.dyn))
	for a := range s.dyn {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}
