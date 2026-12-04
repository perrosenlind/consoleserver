package mcp

import (
	"bytes"
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Protocol versions.
const (
	LatestProtocolVersion = "2025-06-18"
	// DefaultProtocolVersion is assumed when the MCP-Protocol-Version
	// header is absent (per the 2025-06-18 transport spec).
	DefaultProtocolVersion = "2025-03-26"
)

// SupportedProtocolVersions lists accepted versions, newest first.
var SupportedProtocolVersions = []string{"2025-06-18", "2025-03-26"}

// Header names.
const (
	HeaderSessionID       = "Mcp-Session-Id"
	HeaderProtocolVersion = "MCP-Protocol-Version"
)

// JSON-RPC error codes.
const (
	codeParse          = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternal       = -32603
)

// Options configures the server.
type Options struct {
	Name           string // serverInfo.name (default "csd")
	Version        string
	Instructions   string
	MaxBodyBytes   int64         // default 1 MiB
	MaxSessions    int           // default 256
	SessionIdleTTL time.Duration // default 1h
	MaxBatch       int           // default 32
	AllowedOrigins []string      // extra allowed Origin hosts besides the request Host
	Authz          authz.Authorizer
	Logger         *slog.Logger
	// AdminTool reports tools reserved for admins (ADR-028 §8: system,
	// network configuration/services, plugins). Nil means none.
	AdminTool func(name string) bool
}

// Server is the MCP endpoint (http.Handler).
type Server struct {
	opts      Options
	log       *slog.Logger
	mu        sync.RWMutex
	tools     map[string]Tool
	order     []string
	resources []ResourceProvider

	sessMu   sync.Mutex
	sessions map[string]*list.Element
	lru      *list.List
	now      func() time.Time
}

type mcpSession struct {
	id       string
	version  string
	client   string
	userID   string // owner (ADR-028): another user's token cannot use it
	lastSeen time.Time
}

// NewServer returns an MCP server with no tools.
func NewServer(opts Options) *Server {
	if opts.Name == "" {
		opts.Name = "csd"
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = 1 << 20
	}
	if opts.MaxSessions <= 0 {
		opts.MaxSessions = 256
	}
	if opts.SessionIdleTTL <= 0 {
		opts.SessionIdleTTL = time.Hour
	}
	if opts.MaxBatch <= 0 {
		opts.MaxBatch = 32
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Server{
		opts: opts, log: opts.Logger.With("component", "mcp"),
		tools: map[string]Tool{}, sessions: map[string]*list.Element{}, lru: list.New(), now: time.Now,
	}
}

// Register adds every tool of p. Duplicate or invalid tools are rejected
// and nothing from p is registered.
func (s *Server) Register(p ToolProvider) error {
	tools := p.Tools()
	s.mu.Lock()
	defer s.mu.Unlock()
	seen := map[string]bool{}
	for _, t := range tools {
		if err := validateTool(t); err != nil {
			return err
		}
		if _, dup := s.tools[t.Name]; dup || seen[t.Name] {
			return fmt.Errorf("mcp: duplicate tool %q", t.Name)
		}
		seen[t.Name] = true
	}
	for _, t := range tools {
		s.tools[t.Name] = t
		s.order = append(s.order, t.Name)
	}
	return nil
}

// RegisterResources adds a resource provider.
func (s *Server) RegisterResources(p ResourceProvider) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.resources = append(s.resources, p)
}

// ToolNames returns registered tool names in registration order.
func (s *Server) ToolNames() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.order)
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
	// Result/Error present => this is a response from the client.
	Result json.RawMessage `json:"result,omitempty"`
	Error  json.RawMessage `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func httpErr(w http.ResponseWriter, status int, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{Code: code, Message: msg}})
}

// originAllowed implements the DNS-rebinding protection required by the
// Streamable HTTP transport: a browser Origin must match the Host.
func (s *Server) originAllowed(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true // non-browser client
	}
	u, err := url.Parse(o)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		return true
	}
	for _, a := range s.opts.AllowedOrigins {
		if strings.EqualFold(a, u.Host) {
			return true
		}
	}
	return false
}

func newSessionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (s *Server) createSession(version, client, userID string) string {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	for s.lru.Len() >= s.opts.MaxSessions {
		old := s.lru.Back()
		s.lru.Remove(old)
		delete(s.sessions, old.Value.(*mcpSession).id)
	}
	ms := &mcpSession{id: newSessionID(), version: version, client: client, userID: userID, lastSeen: s.now()}
	s.sessions[ms.id] = s.lru.PushFront(ms)
	return ms.id
}

// lookupSession returns the session (touching it) or nil if unknown/expired.
func (s *Server) lookupSession(id string) *mcpSession {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	el, ok := s.sessions[id]
	if !ok {
		return nil
	}
	ms := el.Value.(*mcpSession)
	if s.now().Sub(ms.lastSeen) > s.opts.SessionIdleTTL {
		s.lru.Remove(el)
		delete(s.sessions, id)
		return nil
	}
	ms.lastSeen = s.now()
	s.lru.MoveToFront(el)
	return ms
}

func (s *Server) deleteSession(id string) bool {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	el, ok := s.sessions[id]
	if ok {
		s.lru.Remove(el)
		delete(s.sessions, id)
	}
	return ok
}

// SessionCount returns the number of live MCP sessions.
func (s *Server) SessionCount() int {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	return s.lru.Len()
}

// ServeHTTP implements the Streamable HTTP transport (JSON responses only;
// no server-initiated SSE stream).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !s.originAllowed(r) {
		httpErr(w, http.StatusForbidden, codeInvalidRequest, "origin not allowed")
		return
	}
	if v := r.Header.Get(HeaderProtocolVersion); v != "" && !slices.Contains(SupportedProtocolVersions, v) {
		httpErr(w, http.StatusBadRequest, codeInvalidRequest, "unsupported MCP-Protocol-Version "+v)
		return
	}
	sid := r.Header.Get(HeaderSessionID)
	switch r.Method {
	case http.MethodPost:
	case http.MethodDelete:
		if sid == "" || !s.deleteSession(sid) {
			httpErr(w, http.StatusNotFound, codeInvalidRequest, "unknown session")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	default:
		w.Header().Set("Allow", "POST, DELETE")
		httpErr(w, http.StatusMethodNotAllowed, codeInvalidRequest, "only POST and DELETE are supported (no SSE stream)")
		return
	}
	var sess *mcpSession
	if sid != "" {
		if sess = s.lookupSession(sid); sess == nil {
			httpErr(w, http.StatusNotFound, codeInvalidRequest, "unknown or expired session; re-initialize")
			return
		}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.opts.MaxBodyBytes))
	if err != nil {
		httpErr(w, http.StatusRequestEntityTooLarge, codeInvalidRequest, "request body too large")
		return
	}
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		httpErr(w, http.StatusBadRequest, codeParse, "empty body")
		return
	}

	p := authz.PrincipalOf(r.Context())
	if _, ok := authz.FromContext(r.Context()); !ok {
		p = authz.Resolve(r)
	}
	p.Source = contracts.SourceMCP
	if sess != nil && sess.userID != p.UserID {
		httpErr(w, http.StatusNotFound, codeInvalidRequest, "unknown or expired session; re-initialize")
		return
	}
	if r.Header.Get(authz.HeaderClientID) == "" {
		switch {
		case sess != nil:
			p.ClientID = "mcp-" + sess.id[:12]
		default:
			p.ClientID = "mcp-" + p.ClientID
		}
	}
	ctx := authz.WithPrincipal(r.Context(), p)

	var reqs []rpcRequest
	batch := body[0] == '['
	if batch {
		if err := json.Unmarshal(body, &reqs); err != nil {
			httpErr(w, http.StatusBadRequest, codeParse, "parse error: "+err.Error())
			return
		}
		if len(reqs) == 0 || len(reqs) > s.opts.MaxBatch {
			httpErr(w, http.StatusBadRequest, codeInvalidRequest, fmt.Sprintf("batch must contain 1..%d messages", s.opts.MaxBatch))
			return
		}
	} else {
		var one rpcRequest
		if err := json.Unmarshal(body, &one); err != nil {
			httpErr(w, http.StatusBadRequest, codeParse, "parse error: "+err.Error())
			return
		}
		reqs = []rpcRequest{one}
	}

	var out []rpcResponse
	for _, req := range reqs {
		if len(req.ID) == 0 || req.Method == "" && (req.Result != nil || req.Error != nil) {
			// notification or a response to a server request: no reply
			continue
		}
		resp, newSID := s.dispatch(ctx, p, req)
		if newSID != "" {
			w.Header().Set(HeaderSessionID, newSID)
		}
		out = append(out, resp)
	}
	if len(out) == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if batch {
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	_ = json.NewEncoder(w).Encode(out[0])
}

func errResp(id json.RawMessage, code int, msg string) rpcResponse {
	return rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: code, Message: msg}}
}

func (s *Server) dispatch(ctx context.Context, p contracts.Principal, req rpcRequest) (rpcResponse, string) {
	if req.JSONRPC != "2.0" {
		return errResp(req.ID, codeInvalidRequest, `jsonrpc must be "2.0"`), ""
	}
	ok := func(v any) rpcResponse { return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: v} }
	if err := methodAllowed(p, req.Method); err != nil {
		return errResp(req.ID, codeInvalidRequest, "forbidden: "+err.Error()), ""
	}
	if err := authz.Allow(s.opts.Authz, p, "mcp."+req.Method, "mcp"); err != nil {
		return errResp(req.ID, codeInvalidRequest, "forbidden: "+err.Error()), ""
	}
	switch req.Method {
	case "initialize":
		var prm struct {
			ProtocolVersion string `json:"protocolVersion"`
			ClientInfo      struct {
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"clientInfo"`
		}
		if err := json.Unmarshal(orEmpty(req.Params), &prm); err != nil {
			return errResp(req.ID, codeInvalidParams, "invalid initialize params"), ""
		}
		v := LatestProtocolVersion
		if slices.Contains(SupportedProtocolVersions, prm.ProtocolVersion) {
			v = prm.ProtocolVersion
		}
		sid := s.createSession(v, prm.ClientInfo.Name, p.UserID)
		return ok(map[string]any{
			"protocolVersion": v,
			"capabilities": map[string]any{
				"tools":     map[string]any{"listChanged": false},
				"resources": map[string]any{"listChanged": false, "subscribe": false},
			},
			"serverInfo":   map[string]any{"name": s.opts.Name, "title": "csd console server", "version": s.opts.Version},
			"instructions": s.opts.Instructions,
		}), sid
	case "ping":
		return ok(map[string]any{}), ""
	case "tools/list":
		return ok(map[string]any{"tools": s.listTools()}), ""
	case "tools/call":
		return s.callTool(ctx, p, req), ""
	case "resources/list":
		res, err := s.listResources(ctx)
		if err != nil {
			return errResp(req.ID, codeInternal, err.Error()), ""
		}
		return ok(map[string]any{"resources": res}), ""
	case "resources/templates/list":
		return ok(map[string]any{"resourceTemplates": s.listTemplates()}), ""
	case "resources/read":
		var prm struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(orEmpty(req.Params), &prm); err != nil || prm.URI == "" {
			return errResp(req.ID, codeInvalidParams, "uri is required"), ""
		}
		contents, err := s.readResource(ctx, prm.URI)
		if err != nil {
			var ce *contracts.Error
			if errors.As(err, &ce) && ce.Code == contracts.ErrNotFound {
				return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32002, Message: "resource not found", Data: map[string]any{"uri": prm.URI}}}, ""
			}
			return errResp(req.ID, codeInternal, err.Error()), ""
		}
		return ok(map[string]any{"contents": contents}), ""
	default:
		return errResp(req.ID, codeMethodNotFound, "method not found: "+req.Method), ""
	}
}

func orEmpty(b json.RawMessage) json.RawMessage {
	if len(b) == 0 || string(b) == "null" {
		return json.RawMessage("{}")
	}
	return b
}

func (s *Server) listTools() []Tool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Tool, 0, len(s.order))
	for _, n := range s.order {
		out = append(out, s.tools[n])
	}
	return out
}

func (s *Server) callTool(ctx context.Context, p contracts.Principal, req rpcRequest) (resp rpcResponse) {
	var prm struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(orEmpty(req.Params), &prm); err != nil || prm.Name == "" {
		return errResp(req.ID, codeInvalidParams, "name is required")
	}
	s.mu.RLock()
	t, found := s.tools[prm.Name]
	s.mu.RUnlock()
	if !found {
		return errResp(req.ID, codeInvalidParams, "unknown tool: "+prm.Name)
	}
	if err := s.toolAllowed(p, t); err != nil {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: ErrorResult(err, nil)}
	}
	if err := authz.Allow(s.opts.Authz, p, "mcp.tool."+t.Name, "mcp"); err != nil {
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: ErrorResult(contracts.Errf(contracts.ErrForbidden, err.Error()), nil)}
	}
	defer func() {
		if rec := recover(); rec != nil {
			s.log.Error("mcp tool panic", "tool", t.Name, "panic", rec)
			resp = errResp(req.ID, codeInternal, "tool failed")
		}
	}()
	res, err := t.Handler(ctx, Call{Principal: p, Args: prm.Arguments})
	switch {
	case IsInvalidParams(err):
		return errResp(req.ID, codeInvalidParams, err.Error())
	case err != nil:
		res = ErrorResult(err, nil)
	case res == nil:
		res = TextResult("ok", nil)
	}
	if res.Content == nil {
		res.Content = []Content{}
	}
	return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: res}
}

func (s *Server) providers() []ResourceProvider {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.resources)
}

func (s *Server) listResources(ctx context.Context) ([]Resource, error) {
	out := []Resource{}
	for _, p := range s.providers() {
		rs, err := p.Resources(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, rs...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].URI < out[j].URI })
	return out, nil
}

func (s *Server) listTemplates() []ResourceTemplate {
	out := []ResourceTemplate{}
	for _, p := range s.providers() {
		out = append(out, p.Templates()...)
	}
	return out
}

func (s *Server) readResource(ctx context.Context, uri string) ([]ResourceContents, error) {
	for _, p := range s.providers() {
		c, err := p.Read(ctx, uri)
		if err != nil {
			return nil, err
		}
		if c != nil {
			return c, nil
		}
	}
	return nil, contracts.Errf(contracts.ErrNotFound, "resource not found")
}
