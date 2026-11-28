package update

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Agent-side bounds of system/update/activate (internal/agent/system).
const (
	agentMinHealth     = 30 * time.Second
	agentMaxHealth     = 30 * time.Minute
	agentMaxCommit     = time.Hour
	agentDefaultHealth = 180 * time.Second
	commitGrace        = 60 * time.Second
)

// AgentInstaller implements SystemInstaller and TrustUpdater over the host agent's
// /agent/v1/system/update/* endpoints (internal/agent/system/API.md).
//
//   - Stage posts {bundle_path, target_id, version, bundle_id}; the agent copies the bundle into a
//     root-only directory, verifies it against its own trust store, enforces release_seq and
//     min_from_version and extracts the core target. Stage polls the returned job until it ends.
//   - Activate and Rollback return once the agent accepted the job (202): the installer restarts
//     the agent and this process. Activate arms the agent's commit timer (health timeout + 60 s), so
//     the agent rolls back on its own when the new app never commits.
//   - LoadImageFromBundle drives system/images/load (container profile; 501 without a runtime).
type AgentInstaller struct {
	base   *url.URL
	client *http.Client
	// Poll is the job poll interval (default 2s); StageTimeout bounds a stage or image job
	// (default 30 min).
	Poll         time.Duration
	StageTimeout time.Duration
}

// NewAgentInstaller returns an installer for the agent at baseURL (e.g. https://127.0.0.1:7443)
// using c, which must authenticate as the app identity (mTLS).
func NewAgentInstaller(baseURL string, c *http.Client) (*AgentInstaller, error) {
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("update: invalid agent URL %q", baseURL)
	}
	if c == nil {
		return nil, fmt.Errorf("update: agent HTTP client required")
	}
	return &AgentInstaller{base: u, client: c, Poll: 2 * time.Second, StageTimeout: 30 * time.Minute}, nil
}

// ErrNoImageRuntime is wrapped by LoadImageFromBundle when the agent answers 501: the host has no
// container runtime (native profile).
var ErrNoImageRuntime = &contracts.Error{Code: contracts.ErrUnavailable, Message: "no container runtime on this host"}

// statusError keeps the agent's HTTP status next to the decoded error.
type statusError struct {
	status int
	err    *contracts.Error
}

func (e *statusError) Error() string { return e.err.Error() }
func (e *statusError) Unwrap() error { return e.err }

// agentJob is the subset of the agent's Job used here.
type agentJob struct {
	ID     string           `json:"id"`
	State  string           `json:"state"`
	Result json.RawMessage  `json:"result,omitempty"`
	Error  *contracts.Error `json:"error,omitempty"`
}

type jobReply struct {
	OperationID string   `json:"operation_id"`
	Job         agentJob `json:"job"`
}

func (a *AgentInstaller) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	u := *a.base
	u.Path = a.base.Path + path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return &contracts.Error{Code: contracts.ErrUnavailable, Message: "agent unreachable: " + err.Error()}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return &contracts.Error{Code: contracts.ErrUnavailable, Message: "agent response: " + err.Error()}
	}
	if resp.StatusCode >= 300 {
		var env struct {
			Error *contracts.Error `json:"error"`
		}
		if json.Unmarshal(data, &env) == nil && env.Error != nil && env.Error.Code != "" {
			return &statusError{status: resp.StatusCode, err: env.Error}
		}
		code := contracts.ErrInternal
		switch resp.StatusCode {
		case http.StatusBadRequest:
			code = contracts.ErrInvalid
		case http.StatusForbidden:
			code = contracts.ErrForbidden
		case http.StatusNotFound:
			code = contracts.ErrNotFound
		case http.StatusConflict:
			code = contracts.ErrConflict
		case http.StatusNotImplemented, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			code = contracts.ErrUnavailable
		}
		return &statusError{status: resp.StatusCode, err: &contracts.Error{Code: code, Message: fmt.Sprintf("agent %s %s: HTTP %d", method, path, resp.StatusCode)}}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return &contracts.Error{Code: contracts.ErrInternal, Message: "decode agent response: " + err.Error()}
	}
	return nil
}

// runJob starts a job and polls it until it ends; it returns the job result.
func (a *AgentInstaller) runJob(ctx context.Context, path string, in any) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, a.StageTimeout)
	defer cancel()
	var r jobReply
	if err := a.call(ctx, http.MethodPost, path, in, &r); err != nil {
		return nil, err
	}
	j := r.Job
	id := r.OperationID
	if id == "" {
		id = j.ID
	}
	t := time.NewTicker(a.Poll)
	defer t.Stop()
	for j.State == "running" || j.State == "" {
		select {
		case <-ctx.Done():
			return nil, &contracts.Error{Code: contracts.ErrUnavailable, Message: "agent job " + id + " did not finish: " + ctx.Err().Error()}
		case <-t.C:
		}
		if err := a.call(ctx, http.MethodGet, "/agent/v1/system/jobs/"+url.PathEscape(id), nil, &j); err != nil {
			if ctx.Err() != nil {
				return nil, &contracts.Error{Code: contracts.ErrUnavailable, Message: "agent job " + id + " did not finish: " + ctx.Err().Error()}
			}
			continue // transient: keep polling until the deadline
		}
	}
	if j.State != "succeeded" {
		if j.Error != nil {
			return nil, j.Error
		}
		return nil, &contracts.Error{Code: contracts.ErrInternal, Message: "agent job " + id + " ended " + j.State}
	}
	return j.Result, nil
}

// Stage implements SystemInstaller. Only the bundle path and the target's member path are sent:
// the agent re-derives everything else from the bundle it verifies itself.
func (a *AgentInstaller) Stage(ctx context.Context, req StageRequest) (StageResult, error) {
	body := map[string]string{"bundle_path": req.BundlePath, "target_id": req.Target.Path, "version": req.Version, "bundle_id": req.BundleID}
	raw, err := a.runJob(ctx, "/agent/v1/system/update/stage", body)
	if err != nil {
		return StageResult{}, err
	}
	var res StageResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return StageResult{}, &contracts.Error{Code: contracts.ErrInternal, Message: "decode stage result: " + err.Error()}
	}
	return res, nil
}

// activateTimeouts maps the app's health gate to the agent's bounds.
func activateTimeouts(gate time.Duration) (health, commit time.Duration) {
	health = gate
	if health <= 0 {
		health = agentDefaultHealth
	}
	health = min(max(health, agentMinHealth), agentMaxHealth)
	commit = min(health+commitGrace, agentMaxCommit)
	return health, commit
}

// Activate implements SystemInstaller.
func (a *AgentInstaller) Activate(ctx context.Context, req ActivateRequest) error {
	gate := req.HealthTimeout
	if gate == 0 && req.HealthTimeoutS != "" {
		gate, _ = time.ParseDuration(req.HealthTimeoutS)
	}
	health, commit := activateTimeouts(gate)
	body := map[string]any{"version": req.Version, "health_timeout": health.String(), "commit_timeout": commit.String()}
	if req.BreakingSchema {
		body["breaking_schema"] = true
	}
	if req.BackupRef != "" {
		body["backup_ref"] = req.BackupRef
	}
	return a.call(ctx, http.MethodPost, "/agent/v1/system/update/activate", body, nil)
}

// Commit implements SystemInstaller (idempotent on the agent).
func (a *AgentInstaller) Commit(ctx context.Context, version string) error {
	return a.call(ctx, http.MethodPost, "/agent/v1/system/update/commit", map[string]string{"version": version}, nil)
}

// Rollback implements SystemInstaller.
func (a *AgentInstaller) Rollback(ctx context.Context, req RollbackRequest) error {
	return a.call(ctx, http.MethodPost, "/agent/v1/system/update/rollback", req, nil)
}

// State implements SystemInstaller.
func (a *AgentInstaller) State(ctx context.Context) (InstallState, error) {
	var st InstallState
	err := a.call(ctx, http.MethodGet, "/agent/v1/system/update/state", nil, &st)
	return st, err
}

// UpdateTrust implements TrustUpdater: the agent re-verifies the committed bundle and applies only
// the rotation that bundle announces.
func (a *AgentInstaller) UpdateTrust(ctx context.Context, req TrustRequest) error {
	return a.call(ctx, http.MethodPost, "/agent/v1/system/update/trust", req, nil)
}

// LoadImageFromBundle loads the images target targetPath of the uploaded bundle through the agent,
// which verifies the bundle itself. When the host has no container runtime (agent 501) the error
// wraps ErrNoImageRuntime (code unavailable).
func (a *AgentInstaller) LoadImageFromBundle(ctx context.Context, bundlePath, targetPath string) error {
	_, err := a.runJob(ctx, "/agent/v1/system/images/load", map[string]string{"bundle_path": bundlePath, "target_id": targetPath})
	var se *statusError
	if errors.As(err, &se) && se.status == http.StatusNotImplemented {
		return fmt.Errorf("%w: %s", ErrNoImageRuntime, se.err.Message)
	}
	return err
}

var (
	_ SystemInstaller   = (*AgentInstaller)(nil)
	_ TrustUpdater      = (*AgentInstaller)(nil)
	_ BundleImageLoader = (*AgentInstaller)(nil)
)
