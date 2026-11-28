package opsapi

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// MaxReason bounds the reboot/shutdown reason.
const MaxReason = 512

var serviceNameRe = regexp.MustCompile(`^[a-z][a-z0-9@._-]{0,63}$`)

// agentErr maps agent errors: unreachable, or the route missing on the
// agent, becomes 503 with details.component="agent"; everything else
// (409 busy, 404 unknown unit with an envelope, ...) passes through.
func agentErr(err error) error {
	var ce *contracts.Error
	if agentclient.IsEndpointMissing(err) {
		return &contracts.Error{Code: contracts.ErrUnavailable, Message: "host agent system API unavailable",
			Details: map[string]any{"component": "agent", "reason": "endpoint_missing"}}
	}
	if errors.As(err, &ce) && ce.Code == contracts.ErrUnavailable {
		d := map[string]any{"component": "agent"}
		for k, v := range ce.Details {
			if k != "component" {
				d[k] = v
			}
		}
		return &contracts.Error{Code: contracts.ErrUnavailable, Message: ce.Message, Details: d}
	}
	return err
}

// agentCtx attaches the end-user principal and request id for agent audit.
func agentCtx(r *http.Request, p contracts.Principal) context.Context {
	return agentclient.WithCall(r.Context(), agentclient.CallContext{Principal: &p, RequestID: r.Header.Get("X-Request-Id")})
}

func (h *Handler) systemReady(w http.ResponseWriter) bool {
	if h.d.System == nil {
		unavailable(w, "agent", "host agent client not configured")
		return false
	}
	return true
}

func (h *Handler) services(w http.ResponseWriter, r *http.Request) {
	p, ok := restx.Allow(h.d.Authz, w, r, "system_services.list", "system_services")
	if !ok || !h.systemReady(w) {
		return
	}
	q, ok := restx.ParsePage(w, r)
	if !ok {
		return
	}
	svcs, err := h.d.System.SystemServices(agentCtx(r, p))
	if err != nil {
		restx.WriteError(w, agentErr(err))
		return
	}
	svcs = append([]agentclient.ServiceState(nil), svcs...)
	sort.SliceStable(svcs, func(i, j int) bool { return svcs[i].Name < svcs[j].Name })
	restx.WriteJSON(w, http.StatusOK, restx.Paginate(svcs, func(s agentclient.ServiceState) string { return s.Name }, q))
}

type confirmReq struct {
	Confirm bool `json:"confirm"`
}

func (h *Handler) restartService(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	p, ok := h.guard(w, r, "system_services.restart", "system_services:"+name)
	if !ok || !h.systemReady(w) {
		return
	}
	if !serviceNameRe.MatchString(name) {
		restx.WriteError(w, restx.InvalidField("name", "invalid service name"))
		return
	}
	var req confirmReq
	if !restx.Decode(w, r, &req, true) {
		return
	}
	if !req.Confirm {
		restx.WriteError(w, restx.InvalidField("confirm", "must be true"))
		return
	}
	if err := h.d.System.RestartService(agentCtx(r, p), name); err != nil {
		restx.WriteError(w, agentErr(err))
		return
	}
	h.log.Info("service restart requested", "service", name, "principal", p.Name, "source", p.Source)
	restx.WriteJSON(w, http.StatusAccepted, map[string]any{"accepted": true, "service": name})
}

type powerReq struct {
	Reason  string `json:"reason"`
	Confirm bool   `json:"confirm"`
}

func (h *Handler) power(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := h.guard(w, r, "system."+action, "system")
		if !ok || !h.systemReady(w) {
			return
		}
		var req powerReq
		if !restx.Decode(w, r, &req, false) {
			return
		}
		if !req.Confirm {
			restx.WriteError(w, restx.InvalidField("confirm", "must be true"))
			return
		}
		req.Reason = strings.TrimSpace(req.Reason)
		if req.Reason == "" {
			restx.WriteError(w, restx.InvalidField("reason", "required"))
			return
		}
		if utf8.RuneCountInString(req.Reason) > MaxReason || strings.ContainsAny(req.Reason, "\x00\r\n") {
			restx.WriteError(w, restx.InvalidField("reason", "at most 512 characters on one line"))
			return
		}
		ctx := agentCtx(r, p)
		var err error
		if action == "reboot" {
			err = h.d.System.Reboot(ctx, req.Reason)
		} else {
			err = h.d.System.Shutdown(ctx, req.Reason)
		}
		if err != nil {
			restx.WriteError(w, agentErr(err))
			return
		}
		h.log.Warn("host power action requested", "action", action, "reason", req.Reason, "principal", p.Name, "source", p.Source)
		restx.WriteJSON(w, http.StatusAccepted, map[string]any{"accepted": true, "action": action})
	}
}
