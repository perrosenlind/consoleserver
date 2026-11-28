package updatewire

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/update"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DefaultJobPoll is how often AgentPackages polls a running agent job.
const DefaultJobPoll = 2 * time.Second

var (
	_ update.OSPackages          = AgentPackages{}
	_ update.OSPackagesRefresher = AgentPackages{}
)

// AgentPackages implements update.OSPackages over the agent's job-based package API
// (internal/agent/system/API.md "OS packages"):
//
//	GET  system/packages/upgradable[?refresh=1] -> {"items":[…],"refreshed","truncated"}
//	POST system/packages/upgrade {"packages":[…],"confirm":true} -> 202 {"operation_id","job"}
//	GET  system/jobs/{id} until the job leaves "running"
type AgentPackages struct {
	Agent AgentCaller
	// Poll is the job poll interval (default DefaultJobPoll); Timeout bounds a whole upgrade
	// including polling (default 70 min: the agent stops apt jobs after 1 h).
	Poll    time.Duration
	Timeout time.Duration
}

// agentJob is the subset of the agent's Job used here.
type agentJob struct {
	ID     string           `json:"id"`
	State  string           `json:"state"`
	Result json.RawMessage  `json:"result,omitempty"`
	Error  *contracts.Error `json:"error,omitempty"`
	Output string           `json:"output,omitempty"`
}

// Upgradable implements update.OSPackages from the agent's cached apt lists (no refresh: nothing
// goes online unless the operator asks for it).
func (a AgentPackages) Upgradable(ctx context.Context) ([]update.Package, error) {
	return a.list(ctx, false)
}

// RefreshUpgradable implements update.OSPackagesRefresher: the agent runs `apt-get update` first
// (409 conflict while a dpkg/apt lock is held or a package job runs).
func (a AgentPackages) RefreshUpgradable(ctx context.Context) ([]update.Package, error) {
	return a.list(ctx, true)
}

func (a AgentPackages) list(ctx context.Context, refresh bool) ([]update.Package, error) {
	path, d := PathPackages, listTimeout
	if refresh {
		path, d = PathPackages+"?refresh=1", refreshTimeout
	}
	var raw json.RawMessage
	if err := call(ctx, a.Agent, d, http.MethodGet, path, nil, &raw); err != nil {
		return nil, err
	}
	raw = bytes.TrimSpace(raw)
	var ps []update.Package
	switch {
	case len(raw) == 0 || string(raw) == "null":
	case raw[0] == '[': // bare array (system/packages/updates alias)
		if err := json.Unmarshal(raw, &ps); err != nil {
			return nil, contracts.Errf(contracts.ErrInternal, "decode agent packages: "+err.Error())
		}
	default:
		var page struct {
			Items []update.Package `json:"items"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, contracts.Errf(contracts.ErrInternal, "decode agent packages: "+err.Error())
		}
		ps = page.Items
	}
	if len(ps) > MaxPackages {
		ps = ps[:MaxPackages]
	}
	if ps == nil {
		ps = []update.Package{}
	}
	return ps, nil
}

// Upgrade implements update.OSPackages: it starts a packages.upgrade job (confirm is always sent;
// the app's own confirmation gate is update.Service.OSUpgrade) and polls it to completion. A 409
// from the agent (dpkg/apt lock held, maintenance flag, another job) is returned as conflict; a
// failed job returns the job's error (an apt lock failure is conflict there too), a canceled job
// unavailable. Upgraded is derived from the upgradable list before and after the job (best effort;
// the requested names when a list fails).
func (a AgentPackages) Upgrade(ctx context.Context, packages []string) (update.OSUpgradeResult, error) {
	if packages == nil {
		packages = []string{}
	}
	timeout := a.Timeout
	if timeout <= 0 {
		timeout = upgradeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	before, berr := a.Upgradable(ctx)

	var start struct {
		OperationID string   `json:"operation_id"`
		Job         agentJob `json:"job"`
	}
	if err := call(ctx, a.Agent, listTimeout, http.MethodPost, PathPackageUpgrade,
		map[string]any{"packages": packages, "confirm": true}, &start); err != nil {
		return update.OSUpgradeResult{}, err
	}
	j, err := a.wait(ctx, start.OperationID, start.Job)
	if err != nil {
		return update.OSUpgradeResult{Log: tail(j.Output)}, err
	}
	var r struct {
		RebootRequired bool     `json:"reboot_required"`
		RebootPackages []string `json:"reboot_packages"`
	}
	if len(j.Result) > 0 {
		if err := json.Unmarshal(j.Result, &r); err != nil {
			return update.OSUpgradeResult{}, contracts.Errf(contracts.ErrInternal, "decode upgrade result: "+err.Error())
		}
	}
	res := update.OSUpgradeResult{RebootRequired: r.RebootRequired, RebootPackages: capList(r.RebootPackages), Log: tail(j.Output)}
	after, aerr := a.Upgradable(ctx)
	switch {
	case berr == nil && aerr == nil:
		res.Upgraded = upgradedNames(before, after, packages)
	default:
		res.Upgraded = capList(packages)
	}
	if res.Upgraded == nil {
		res.Upgraded = []string{}
	}
	return res, nil
}

// wait polls job id (starting from the 202 snapshot j) until it is no longer running.
// Transient poll errors are retried until ctx ends; a vanished job (404) is final.
func (a AgentPackages) wait(ctx context.Context, id string, j agentJob) (agentJob, error) {
	if id == "" {
		id = j.ID
	}
	poll := a.Poll
	if poll <= 0 {
		poll = DefaultJobPoll
	}
	t := time.NewTicker(poll)
	defer t.Stop()
	for j.State == "running" || j.State == "" {
		if id == "" {
			return j, contracts.Errf(contracts.ErrInternal, "agent returned no job id")
		}
		select {
		case <-ctx.Done():
			return j, &contracts.Error{Code: contracts.ErrUnavailable,
				Message: "agent job " + id + " did not finish: " + ctx.Err().Error()}
		case <-t.C:
		}
		var next agentJob
		err := call(ctx, a.Agent, pollTimeout, http.MethodGet, PathJobs+url.PathEscape(id), nil, &next)
		var ce *contracts.Error
		switch {
		case err == nil:
			j = next
		case errors.As(err, &ce) && ce.Code == contracts.ErrNotFound:
			return j, &contracts.Error{Code: contracts.ErrNotFound, Message: "agent job " + id + " is gone: " + ce.Message}
		}
	}
	switch j.State {
	case "succeeded":
		return j, nil
	case "canceled":
		msg := "agent job " + id + " was canceled"
		if j.Error != nil && j.Error.Message != "" {
			msg += ": " + j.Error.Message
		}
		return j, &contracts.Error{Code: contracts.ErrUnavailable, Message: msg}
	}
	if j.Error != nil && j.Error.Code != "" {
		return j, j.Error
	}
	return j, &contracts.Error{Code: contracts.ErrInternal, Message: "agent job " + id + " ended " + j.State}
}

// upgradedNames are the packages that were upgradable before and are no longer upgradable to the
// same candidate afterwards, limited to requested when it is non-empty.
func upgradedNames(before, after []update.Package, requested []string) []string {
	still := map[string]string{}
	for _, p := range after {
		still[p.Name] = p.Candidate
	}
	want := map[string]bool{}
	for _, n := range requested {
		want[n] = true
	}
	var out []string
	for _, p := range before {
		if len(want) > 0 && !want[p.Name] {
			continue
		}
		if c, ok := still[p.Name]; ok && c == p.Candidate {
			continue
		}
		out = append(out, p.Name)
	}
	return capList(out)
}

func capList(s []string) []string {
	if len(s) > MaxPackages {
		return s[:MaxPackages]
	}
	return s
}

func tail(s string) string {
	if len(s) > MaxUpgradeLog {
		return s[len(s)-MaxUpgradeLog:]
	}
	return s
}
