package agentclient

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Headers the app sends to the agent on behalf of an end user
// (docs/09-host-agent-api.md §3, ADR-027).
const (
	// HeaderPrincipal carries the JSON-encoded end-user principal (audit only).
	HeaderPrincipal = "X-CSD-Principal"
	// HeaderMgmtPeers carries the comma-separated remote IPs of attached
	// Web/REST/MCP clients so the agent can protect the interface carrying
	// a management session (ADR-027).
	HeaderMgmtPeers = "X-CSD-Mgmt-Peers"
	// HeaderMgmtListener carries the local listener address serving those
	// clients (ADR-027 MgmtContext.listener).
	HeaderMgmtListener = "X-CSD-Mgmt-Listener"
	// HeaderRequestID is the request correlation id.
	HeaderRequestID = "X-Request-Id"
)

// MaxMgmtPeers bounds the peers sent in HeaderMgmtPeers.
const MaxMgmtPeers = 64

// CallContext is per-call metadata attached to a context with WithCall.
// Every request made with that context (typed helpers and Do) carries it.
type CallContext struct {
	Principal    *contracts.Principal
	MgmtPeers    []string // IP literals; bounded by MaxMgmtPeers
	MgmtListener string   // host:port of the serving listener
	RequestID    string
}

type callKey struct{}

// WithCall returns ctx carrying cc.
func WithCall(ctx context.Context, cc CallContext) context.Context {
	return context.WithValue(ctx, callKey{}, cc)
}

// CallFrom returns the CallContext attached to ctx, if any.
func CallFrom(ctx context.Context) (CallContext, bool) {
	cc, ok := ctx.Value(callKey{}).(CallContext)
	return cc, ok
}

func headerSafe(s string) bool { return !strings.ContainsAny(s, "\r\n\x00") }

// applyCallHeaders sets the principal, management context and request id
// headers from ctx. The principal is sent on mutating requests only.
func applyCallHeaders(ctx context.Context, h http.Header, method string) {
	cc, ok := CallFrom(ctx)
	if !ok {
		return
	}
	if cc.Principal != nil && method != http.MethodGet && method != http.MethodHead {
		if b, err := json.Marshal(cc.Principal); err == nil {
			h.Set(HeaderPrincipal, string(b))
		}
	}
	if len(cc.MgmtPeers) > 0 {
		peers := cc.MgmtPeers
		if len(peers) > MaxMgmtPeers {
			peers = peers[:MaxMgmtPeers]
		}
		v := strings.Join(peers, ",")
		if headerSafe(v) {
			h.Set(HeaderMgmtPeers, v)
		}
	}
	if cc.MgmtListener != "" && headerSafe(cc.MgmtListener) {
		h.Set(HeaderMgmtListener, cc.MgmtListener)
	}
	if cc.RequestID != "" && headerSafe(cc.RequestID) && h.Get(HeaderRequestID) == "" {
		h.Set(HeaderRequestID, cc.RequestID)
	}
}

// unreachable is the error for a transport failure talking to the agent.
func unreachable(err error) *contracts.Error {
	return &contracts.Error{Code: contracts.ErrUnavailable, Message: "agent unreachable: " + err.Error(),
		Details: map[string]any{"component": "agent", "reason": "agent unreachable"}}
}

// proxyPrefixes are the agent API trees Do may reach (netsvc API.md).
var proxyPrefixes = []string{"/agent/v1/network/", "/agent/v1/services/", "/agent/v1/pcap/"}

// ProxyAllowed reports whether escapedPath is a clean path in one of the
// network, services or pcap trees of the agent API.
func ProxyAllowed(escapedPath string) bool {
	if escapedPath == "" || strings.ContainsAny(escapedPath, "?#\\\x00") || path.Clean(escapedPath) != escapedPath {
		return false
	}
	for _, seg := range strings.Split(escapedPath, "/") {
		u, err := url.PathUnescape(seg)
		if err != nil || u == "." || u == ".." || strings.ContainsRune(u, 0) {
			return false
		}
	}
	if escapedPath == "/agent/v1/services" {
		return true
	}
	for _, p := range proxyPrefixes {
		if strings.HasPrefix(escapedPath, p) {
			return true
		}
	}
	return false
}

// Do sends a raw request to the agent and returns the response without
// interpreting its status, for streaming proxies. escapedPath must be an
// already-escaped path accepted by ProxyAllowed (callers PathEscape every
// segment they substitute). header is copied as given; the CallContext of
// ctx is applied on top. The request has no global timeout: bound it with
// ctx. The caller must close the response body.
//
// A transport failure returns *contracts.Error unavailable with
// details.component "agent"; a cancelled ctx returns ctx.Err().
func (c *Client) Do(ctx context.Context, method, escapedPath string, query url.Values, header http.Header, body io.Reader) (*http.Response, error) {
	if !ProxyAllowed(escapedPath) {
		return nil, contracts.Errf(contracts.ErrForbidden, "agent path not allowed")
	}
	unesc, err := url.PathUnescape(escapedPath)
	if err != nil {
		return nil, contracts.Errf(contracts.ErrInvalid, "bad agent path")
	}
	u := *c.base
	u.Path = c.base.Path + unesc
	u.RawPath = c.base.EscapedPath() + escapedPath
	u.RawQuery = ""
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, contracts.Errf(contracts.ErrInternal, err.Error())
	}
	for k, vs := range header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	applyCallHeaders(ctx, req.Header, method)
	resp, err := c.poll.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, unreachable(err)
	}
	return resp, nil
}

// ResponseError converts a non-2xx agent response into *contracts.Error,
// using the agent's {"error":...} envelope when present. It reads at most
// 64 KiB of the body and does not close it.
func ResponseError(resp *http.Response) *contracts.Error {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return errorFrom(resp.StatusCode, resp.Status, b)
}

// errorFrom builds the error for status with body b.
func errorFrom(status int, statusText string, b []byte) *contracts.Error {
	var env struct {
		Error *contracts.Error `json:"error"`
	}
	if json.Unmarshal(b, &env) == nil && env.Error != nil && env.Error.Code != "" {
		return env.Error
	}
	code := contracts.ErrInternal
	switch status {
	case 400, 405, 413:
		code = contracts.ErrInvalid
	case 401, 403:
		code = contracts.ErrForbidden
	case 404:
		code = contracts.ErrNotFound
	case 409:
		code = contracts.ErrConflict
	case 429:
		code = contracts.ErrResourceLimit
	case 502, 503, 504:
		code = contracts.ErrUnavailable
	}
	msg := strings.TrimSpace(string(b))
	if msg == "" {
		msg = statusText
	}
	if len(msg) > 512 {
		msg = msg[:512]
	}
	return &contracts.Error{Code: code, Message: "agent: " + msg}
}

// ErrorFrom builds the error for an agent response with status and body
// (the agent envelope when present, else a status-derived code).
func ErrorFrom(status int, statusText string, body []byte) *contracts.Error {
	return errorFrom(status, statusText, body)
}
