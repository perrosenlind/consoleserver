package updatewire

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Agent package API paths (internal/agent/system/API.md "OS packages").
const (
	PathPackages       = "/agent/v1/system/packages/upgradable"
	PathPackageUpgrade = "/agent/v1/system/packages/upgrade"
	PathJobs           = "/agent/v1/system/jobs/"
)

// Bounds and per-call deadlines. The HTTP client has no global timeout: every call is bounded by
// its own context deadline, because staging and apt upgrades legitimately take minutes.
const (
	MaxAgentBody    = 1 << 20  // agent responses are ≤ 1 MiB (AGENT_API.md)
	MaxPackages     = 4096     // upgradable packages decoded from the agent
	MaxUpgradeLog   = 16 << 10 // apt output tail kept in the job
	listTimeout     = 3 * time.Minute
	refreshTimeout  = 7 * time.Minute  // agent runs apt-get update (≤ 5 min) first
	upgradeTimeout  = 70 * time.Minute // agent stops apt jobs after 1 h
	pollTimeout     = 30 * time.Second // one job poll
	maxErrorBodyLen = 64 << 10
)

// AgentCaller performs one JSON call against the host agent. path is an absolute agent path such
// as PathUpdateState; in (nil = no body) is JSON-encoded, out (nil = discard) is decoded.
type AgentCaller interface {
	Call(ctx context.Context, method, path string, in, out any) error
}

// HTTPAgent is an AgentCaller over an (mTLS) *http.Client, identity "app".
type HTTPAgent struct {
	base *url.URL
	hc   *http.Client
}

// NewHTTPAgent returns an AgentCaller for the agent at baseURL (e.g. "https://127.0.0.1:7443",
// without /agent/v1). hc carries the mTLS transport; it is copied with Timeout = 0 (each call has
// its own deadline). hc nil uses a default transport (plain/insecure dev only).
func NewHTTPAgent(baseURL string, hc *http.Client) (*HTTPAgent, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("updatewire: bad agent url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("updatewire: agent url must be http(s)://host[:port], got %q", baseURL)
	}
	c := &http.Client{}
	if hc != nil {
		cp := *hc
		c = &cp
	}
	c.Timeout = 0
	return &HTTPAgent{base: u, hc: c}, nil
}

// Call implements AgentCaller.
func (a *HTTPAgent) Call(ctx context.Context, method, path string, in, out any) error {
	u := *a.base
	p, q, _ := strings.Cut(path, "?") // path may carry a query (packages/upgradable?refresh=1)
	u.Path, u.RawQuery = a.base.Path+p, q
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return contracts.Errf(contracts.ErrInternal, "encode agent request: "+err.Error())
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return contracts.Errf(contracts.ErrInternal, err.Error())
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &contracts.Error{Code: contracts.ErrUnavailable, Message: "agent unreachable: " + err.Error(),
			Details: map[string]any{"component": "agent", "reason": "agent unreachable"}}
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyLen))
		return agentclient.ErrorFrom(resp.StatusCode, resp.Status, b)
	}
	lr := &io.LimitedReader{R: resp.Body, N: MaxAgentBody + 1}
	b, err := io.ReadAll(lr)
	if err != nil {
		return &contracts.Error{Code: contracts.ErrUnavailable, Message: "agent response: " + err.Error()}
	}
	if int64(len(b)) > MaxAgentBody {
		return contracts.Errf(contracts.ErrResourceLimit, "agent response exceeds 1 MiB")
	}
	if out == nil || len(bytes.TrimSpace(b)) == 0 {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return contracts.Errf(contracts.ErrInternal, "decode agent response: "+err.Error())
	}
	return nil
}

func call(ctx context.Context, c AgentCaller, d time.Duration, method, path string, in, out any) error {
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	return c.Call(ctx, method, path, in, out)
}
