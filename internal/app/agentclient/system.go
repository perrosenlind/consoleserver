package agentclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/perrosenlind/consoleserver/internal/app/health"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ReasonEndpointMissing is set in Error.Details["reason"] when the agent
// answers 404 without an error envelope, i.e. it does not serve the route
// at all (an older agent, or the system API not built in).
const ReasonEndpointMissing = "endpoint_missing"

// IsEndpointMissing reports whether err says the agent lacks the route.
func IsEndpointMissing(err error) bool {
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrNotFound || ce.Details == nil {
		return false
	}
	return ce.Details["reason"] == ReasonEndpointMissing
}

// Agent system API paths. ASSUMPTION: internal/agent/system did not exist
// when this client was written; these paths were agreed for it.
// docs/09-host-agent-api.md §11 names the unit listing "system/units"; the
// system team is expected to serve "system/services" (see opsapi docs).
const (
	PathHealthSystem   = "/agent/v1/health/system"
	PathSystemServices = "/agent/v1/system/services"
	PathSystemReboot   = "/agent/v1/system/reboot"
	PathSystemShutdown = "/agent/v1/system/shutdown"
)

// MaxServices bounds the services decoded from the agent.
const MaxServices = 256

// HealthSystem returns the agent's system health snapshot
// (GET /agent/v1/health/system). The method value c.HealthSystem is a
// health.AgentHealthFunc.
func (c *Client) HealthSystem(ctx context.Context) (health.AgentSnapshot, error) {
	var s health.AgentSnapshot
	err := c.do(ctx, c.hc, http.MethodGet, PathHealthSystem, nil, nil, &s)
	return s, err
}

// SystemHealth implements health.AgentHealthSource.
func (c *Client) SystemHealth(ctx context.Context) (health.AgentSnapshot, error) {
	return c.HealthSystem(ctx)
}

// ServiceState is one csd systemd unit as reported by the agent.
type ServiceState struct {
	Name        string `json:"name"`
	Unit        string `json:"unit,omitempty"`
	State       string `json:"state,omitempty"`
	ActiveState string `json:"active_state,omitempty"`
	SubState    string `json:"sub_state,omitempty"`
	Health      string `json:"health,omitempty"`
	Since       string `json:"since,omitempty"`
	Restarts    int    `json:"restarts"`
	Version     string `json:"version,omitempty"`
	Restartable *bool  `json:"restartable,omitempty"`
}

// SystemServices lists the csd units. The agent may answer a bare JSON
// array or a Page ({"items": [...]}); both are accepted. At most
// MaxServices entries are returned.
func (c *Client) SystemServices(ctx context.Context) ([]ServiceState, error) {
	var raw json.RawMessage
	if err := c.do(ctx, c.hc, http.MethodGet, PathSystemServices, nil, nil, &raw); err != nil {
		return nil, err
	}
	var list []ServiceState
	if err := json.Unmarshal(raw, &list); err != nil {
		var page struct {
			Items []ServiceState `json:"items"`
		}
		if err2 := json.Unmarshal(raw, &page); err2 != nil {
			return nil, contracts.Errf(contracts.ErrInternal, "decode agent services: "+err.Error())
		}
		list = page.Items
	}
	if len(list) > MaxServices {
		list = list[:MaxServices]
	}
	return list, nil
}

// RestartService asks the agent to restart the csd unit name.
func (c *Client) RestartService(ctx context.Context, name string) error {
	return c.do(ctx, c.hc, http.MethodPost, PathSystemServices+"/"+seg(name)+"/restart", nil, struct{}{}, nil)
}

type powerReq struct {
	Reason string `json:"reason"`
}

// Reboot asks the agent to reboot the host.
func (c *Client) Reboot(ctx context.Context, reason string) error {
	return c.do(ctx, c.hc, http.MethodPost, PathSystemReboot, nil, powerReq{reason}, nil)
}

// Shutdown asks the agent to power the host off.
func (c *Client) Shutdown(ctx context.Context, reason string) error {
	return c.do(ctx, c.hc, http.MethodPost, PathSystemShutdown, nil, powerReq{reason}, nil)
}
