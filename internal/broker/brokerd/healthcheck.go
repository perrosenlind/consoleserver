package brokerd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/obs"
	"github.com/perrosenlind/consoleserver/internal/pki"
)

// Healthcheck queries GET /broker/v1/health of the running broker with the
// broker's own certificate. It returns 0 for ok/degraded, 1 otherwise. The
// request is bounded by ctx's deadline when it has one, else by 5s.
func Healthcheck(ctx context.Context, s *Settings, out io.Writer) int {
	hc := &http.Client{Timeout: 5 * time.Second}
	if _, ok := ctx.Deadline(); ok {
		hc.Timeout = 0
	}
	scheme := "http"
	if !s.InsecureDev {
		scheme = "https"
		var tr *http.Transport
		if s.ManualTLS() {
			tm, err := manualTLS(s.TLSCert, s.TLSKey, s.TLSCA)
			if err != nil {
				fmt.Fprintln(out, "unhealthy:", err)
				return 1
			}
			cfg := tm.agent.Clone()
			vc := identityClient(cfg.Certificates[0], tm.server.ClientCAs, pki.IdentityBroker)
			tr = &http.Transport{TLSClientConfig: vc}
		} else {
			rot, err := pki.NewRotator(pki.RotatorOptions{StateDir: s.StateDir, Component: pki.IdentityBroker, Logger: slog.New(slog.DiscardHandler)})
			if err != nil {
				fmt.Fprintln(out, "unhealthy:", err)
				return 1
			}
			tr = &http.Transport{TLSClientConfig: rot.ClientTLSConfig(pki.IdentityBroker)}
		}
		hc.Transport = tr
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+dialAddr(s.Listen)+"/broker/v1/health", nil)
	if err != nil {
		fmt.Fprintln(out, "unhealthy:", err)
		return 1
	}
	resp, err := hc.Do(req)
	if err != nil {
		fmt.Fprintln(out, "unhealthy:", err)
		return 1
	}
	defer resp.Body.Close()
	var h contracts.Health
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&h); err != nil || h.Status == "" {
		fmt.Fprintf(out, "unhealthy: HTTP %d\n", resp.StatusCode)
		return 1
	}
	fmt.Fprintf(out, "%s %s %s\n", h.Component, h.Status, h.Version)
	if h.Status == obs.StatusOK || h.Status == obs.StatusDegraded {
		return 0
	}
	return 1
}
