package wiring

import (
	"context"
	"log/slog"
	"net"
	"strconv"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/server"
)

// FallbackAP reports whether csd-app should also serve on the Wi-Fi
// fallback AP address: ok is true only when the operator opted in (roaming
// settings) and the AP is configured; host is the AP's own IP address.
type FallbackAP interface {
	FallbackAPHost(ctx context.Context) (host string, ok bool, err error)
}

// ListenerController adds/removes runtime listeners (*server.Server).
type ListenerController interface {
	AddListener(ctx context.Context, l server.Listener) error
	RemoveListener(address string)
}

// ReconcileFallbackAP keeps a runtime listener on the fallback AP address
// in sync with the agent's roaming state until ctx ends: when the operator
// opted in and the AP is up, csd-app also listens on <ap-ip>:<port of the
// primary listener> with the primary listener's service and TLS mode
// (IP_FREEBIND/bind retry covers an AP that is still coming up); otherwise
// the listener is removed. Polls every interval (default 15s).
func ReconcileFallbackAP(ctx context.Context, src FallbackAP, ctl ListenerController, primary server.Listener, interval time.Duration, log *slog.Logger) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	_, port, err := net.SplitHostPort(primary.Address)
	if err != nil {
		log.Warn("fallback AP listener: bad primary listener address", "address", primary.Address)
		return
	}
	if primary.TLS == server.TLSPlain {
		// Plain HTTP is loopback-only; serve the AP with TLS from the
		// self-signed provider instead.
		primary.TLS = server.TLSSelfSigned
	}
	current := ""
	step := func() {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		host, ok, err := src.FallbackAPHost(cctx)
		want := ""
		if err == nil && ok && host != "" {
			want = net.JoinHostPort(host, port)
		}
		if err != nil {
			log.Debug("fallback AP status", "err", err)
			return // keep the current state on transient errors
		}
		if want == current {
			return
		}
		if current != "" {
			ctl.RemoveListener(current)
			current = ""
		}
		if want != "" {
			l := server.Listener{Service: primary.Service, Address: want, TLS: primary.TLS, CertFile: primary.CertFile, KeyFile: primary.KeyFile}
			if err := ctl.AddListener(ctx, l); err != nil {
				log.Warn("fallback AP listener", "address", want, "err", err)
				return
			}
			current = want
		}
	}
	step()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			if current != "" {
				ctl.RemoveListener(current)
			}
			return
		case <-t.C:
			step()
		}
	}
}

// portOf is a small helper for tests and logs.
func portOf(addr string) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}
