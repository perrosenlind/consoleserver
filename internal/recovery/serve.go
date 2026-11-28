package recovery

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"time"
)

// Hosts returns the host names/IPs of the listeners (for the certificate SANs).
func Hosts(ls []Listener) []string {
	var out []string
	for _, l := range ls {
		if h, _, err := net.SplitHostPort(l.Addr); err == nil {
			out = append(out, h)
		}
	}
	return out
}

// TLSDir is where the recovery certificate is kept.
func (s *Server) TLSDir() string { return filepath.Join(s.opt.recoveryDir(), "tls") }

// Serve binds every listener (retrying addresses that are not yet available, e.g. a management
// IP that DHCP has not assigned) and serves until ctx is done. cert is required when any listener
// uses TLS.
func (s *Server) Serve(ctx context.Context, ls []Listener, cert *tls.Certificate, listen func(network, addr string) (net.Listener, error)) error {
	if listen == nil {
		listen = net.Listen
	}
	h := s.Handler()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var servers []*http.Server
	closed := false
	for _, l := range ls {
		if l.TLS && cert == nil {
			return fmt.Errorf("listener %s needs a certificate", l.Addr)
		}
		wg.Go(func() {
			for {
				ln, err := listen("tcp", l.Addr)
				if err == nil {
					srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
						WriteTimeout: 3 * time.Minute, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
					if l.TLS {
						srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*cert}}
						ln = tls.NewListener(ln, srv.TLSConfig)
					}
					mu.Lock()
					if closed {
						mu.Unlock()
						ln.Close()
						return
					}
					servers = append(servers, srv)
					mu.Unlock()
					s.log.Info("listening", "addr", l.Addr, "tls", l.TLS)
					if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
						s.log.Error("serve", "addr", l.Addr, "err", err)
					}
					return
				}
				s.log.Warn("bind failed; retrying", "addr", l.Addr, "err", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(s.bindRetry):
				}
			}
		})
	}
	<-ctx.Done()
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	mu.Lock()
	closed = true
	for _, srv := range servers {
		if srv.Shutdown(sctx) != nil {
			_ = srv.Close()
		}
	}
	mu.Unlock()
	wg.Wait()
	return nil
}

// Healthcheck queries /healthz on the first listener (loopback preferred) and returns nil if it
// answers 200. TLS certificates are not verified (self-check of the local process only).
func Healthcheck(ctx context.Context, ls []Listener) error {
	if len(ls) == 0 {
		return errors.New("no listeners")
	}
	target := ls[0]
	for _, l := range ls {
		if !l.TLS {
			target = l
			break
		}
	}
	scheme := "http"
	tr := &http.Transport{}
	if target.TLS {
		scheme = "https"
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // local self-check
	}
	cl := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+target.Addr+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz: %s", resp.Status)
	}
	return nil
}
