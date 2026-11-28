package plugin

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/tetratelabs/wazero/api"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Host status codes returned (as negative i64) by csd.* imports. Keep in
// sync with plugins/sdk/go (Code* constants) and ABI.md.
const (
	StatusDenied      = -1
	StatusInvalid     = -2
	StatusBudget      = -3
	StatusNotFound    = -4
	StatusQuota       = -5
	StatusTooLarge    = -6
	StatusRiskBlocked = -7
	StatusApproval    = -8
	StatusUnavailable = -9
	StatusInternal    = -10
	StatusNoResult    = -11
)

var statusNames = map[int]string{
	StatusDenied: "capability_denied", StatusInvalid: "invalid_argument", StatusBudget: "budget_exceeded",
	StatusNotFound: "not_found", StatusQuota: "quota_exceeded", StatusTooLarge: "too_large",
	StatusRiskBlocked: "risk_blocked", StatusApproval: "approval_required", StatusUnavailable: "unavailable",
	StatusInternal: "internal", StatusNoResult: "no_result",
}

// hostError is a failed csd.* call.
type hostError struct {
	status int
	msg    string
}

func (e *hostError) Error() string { return statusNames[e.status] + ": " + e.msg }

func herr(status int, f string, a ...any) *hostError {
	return &hostError{status: status, msg: fmt.Sprintf(f, a...)}
}

// callState is the per-invocation host context, carried in the context the
// guest call runs with (wazero passes it to host functions).
type callState struct {
	l        *Loaded
	budget   int
	calls    int
	sessions []string
	pending  []byte
	hasPend  bool
	handles  map[string][]byte // secret handle -> plaintext (never given to guest)
	audited  map[string]bool
}

type callStateKey struct{}

func withCallState(ctx context.Context, cs *callState) context.Context {
	return context.WithValue(ctx, callStateKey{}, cs)
}

func callStateFrom(ctx context.Context) *callState {
	cs, _ := ctx.Value(callStateKey{}).(*callState)
	return cs
}

type hostFunc func(ctx context.Context, cs *callState, in []byte) (any, error)

// hostFunctionNames lists every csd.* import (all are always exported; each
// is gated at call time so modules instantiate regardless of grants).
var hostFunctionNames = map[string]struct{}{
	"result_len": {}, "result_read": {}, "log": {}, "serial_read_buffer": {}, "serial_send": {},
	"http_fetch": {}, "secret_use": {}, "secret_read": {}, "fs_read": {}, "fs_write": {},
	"data_read": {}, "emit_event": {}, "kv_get": {}, "kv_set": {},
}

func (l *Loaded) hostFuncs() map[string]hostFunc {
	return map[string]hostFunc{
		"log":                l.hLog,
		"serial_read_buffer": l.hSerialRead,
		"serial_send":        l.hSerialSend,
		"http_fetch":         l.hHTTPFetch,
		"secret_use":         l.hSecretUse,
		"secret_read":        l.hSecretRead,
		"fs_read":            l.hFSRead,
		"fs_write":           l.hFSWrite,
		"data_read":          l.hDataRead,
		"emit_event":         l.hEmitEvent,
		"kv_get":             l.hKVGet,
		"kv_set":             l.hKVSet,
	}
}

func (l *Loaded) instantiateHostModule(ctx context.Context) error {
	i32, i64 := api.ValueTypeI32, api.ValueTypeI64
	b := l.runtime.NewHostModuleBuilder("csd")
	b.NewFunctionBuilder().WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, _ api.Module, stack []uint64) {
		cs := callStateFrom(ctx)
		if cs == nil || !cs.hasPend {
			stack[0] = api.EncodeI32(0)
			return
		}
		stack[0] = api.EncodeI32(int32(len(cs.pending)))
	}), nil, []api.ValueType{i32}).Export("result_len")
	b.NewFunctionBuilder().WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
		ptr, n := api.DecodeU32(stack[0]), api.DecodeU32(stack[1])
		cs := callStateFrom(ctx)
		if cs == nil || !cs.hasPend {
			stack[0] = api.EncodeI32(StatusNoResult)
			return
		}
		data := cs.pending
		if int(n) < len(data) {
			data = data[:n]
		}
		if !mod.Memory().Write(ptr, data) {
			stack[0] = api.EncodeI32(StatusInvalid)
			return
		}
		cs.pending, cs.hasPend = nil, false
		stack[0] = api.EncodeI32(int32(len(data)))
	}), []api.ValueType{i32, i32}, []api.ValueType{i32}).Export("result_read")
	for name, h := range l.hostFuncs() {
		b.NewFunctionBuilder().WithGoModuleFunction(l.wrap(name, h), []api.ValueType{i32, i32}, []api.ValueType{i64}).Export(name)
	}
	if _, err := b.Instantiate(ctx); err != nil {
		return fmt.Errorf("host module: %w", err)
	}
	return nil
}

// wrap adapts a hostFunc to the (ptr, len) -> i64 import convention.
func (l *Loaded) wrap(name string, h hostFunc) api.GoModuleFunc {
	return func(ctx context.Context, mod api.Module, stack []uint64) {
		cs := callStateFrom(ctx)
		ptr, n := api.DecodeU32(stack[0]), api.DecodeU32(stack[1])
		if cs == nil {
			stack[0] = api.EncodeI64(StatusInternal)
			return
		}
		res, err := l.dispatchHost(ctx, cs, mod, name, h, ptr, n)
		cs.pending, cs.hasPend = nil, false
		if err != nil {
			var he *hostError
			if !errors.As(err, &he) {
				he = herr(StatusInternal, "%v", err)
			}
			cs.pending, _ = json.Marshal(map[string]string{"code": statusNames[he.status], "message": he.msg})
			cs.hasPend = true
			stack[0] = api.EncodeI64(int64(he.status))
			return
		}
		if res == nil {
			stack[0] = 0
			return
		}
		b, merr := json.Marshal(res)
		if merr != nil {
			stack[0] = api.EncodeI64(StatusInternal)
			return
		}
		cs.pending, cs.hasPend = b, true
		stack[0] = uint64(len(b))
	}
}

func (l *Loaded) dispatchHost(ctx context.Context, cs *callState, mod api.Module, name string, h hostFunc, ptr, n uint32) (any, error) {
	cs.calls++
	if cs.calls > cs.budget {
		l.audit(ctx, cs, "plugin.host_call_budget_exceeded", name, "")
		return nil, herr(StatusBudget, "host call budget of %d per call exceeded", cs.budget)
	}
	if n > MaxHostInput {
		return nil, herr(StatusTooLarge, "request of %d bytes exceeds %d", n, MaxHostInput)
	}
	var in []byte
	if n > 0 {
		raw, ok := mod.Memory().Read(ptr, n)
		if !ok {
			return nil, herr(StatusInvalid, "request out of bounds")
		}
		in = append([]byte(nil), raw...)
	}
	return h(ctx, cs, in)
}

// deny records an ungranted call in the audit log and returns the error.
func (l *Loaded) deny(ctx context.Context, cs *callState, fn, capability string) error {
	l.audit(ctx, cs, "plugin.capability_denied", fn, capability)
	return herr(StatusDenied, "capability %s not granted", capability)
}

func (l *Loaded) audit(ctx context.Context, cs *callState, typ, fn, capability string) {
	key := typ + "|" + fn + "|" + capability
	if cs.audited == nil {
		cs.audited = map[string]bool{}
	}
	if cs.audited[key] { // once per call per function, so a loop cannot flood the log
		return
	}
	cs.audited[key] = true
	l.log.Warn("plugin host call refused", "type", typ, "function", fn, "capability", capability)
	if ev := l.e.svc.Events; ev != nil {
		_ = ev.Publish(context.WithoutCancel(ctx), contracts.Event{
			ID: newID(), TS: contracts.Now(), Severity: "warning", Category: "audit", Type: typ,
			Message: fmt.Sprintf("plugin %s: %s refused (%s)", l.Manifest.ID, fn, capability),
			Source:  contracts.SourcePlugin,
			Data:    map[string]any{"plugin_id": l.Manifest.ID, "function": fn, "capability": capability},
		})
	}
}

func decode(in []byte, v any) error {
	if len(in) == 0 {
		return herr(StatusInvalid, "empty request")
	}
	if err := json.Unmarshal(in, v); err != nil {
		return herr(StatusInvalid, "decode request: %v", err)
	}
	return nil
}

func newID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ---- log -----------------------------------------------------------------------

func (l *Loaded) hLog(ctx context.Context, cs *callState, in []byte) (any, error) {
	var req struct {
		Level string         `json:"level"`
		Msg   string         `json:"msg"`
		Attrs map[string]any `json:"attrs"`
	}
	if err := decode(in, &req); err != nil {
		return nil, err
	}
	lvl := slog.LevelInfo
	switch req.Level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	}
	msg := truncate(req.Msg, 1024)
	attrs := make([]any, 0, 2*16)
	n := 0
	for k, v := range req.Attrs {
		if n == 16 {
			break
		}
		attrs = append(attrs, slog.Any("p."+truncate(k, 64), v))
		n++
	}
	l.log.Log(ctx, lvl, msg, attrs...)
	return nil, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ---- serial --------------------------------------------------------------------

func (cs *callState) sessionAllowed(id string) bool {
	return id != "" && slices.Contains(cs.sessions, id)
}

func (l *Loaded) principal() contracts.Principal {
	return contracts.Principal{Name: "plugin:" + l.Manifest.ID, Source: contracts.SourcePlugin, ClientID: "plugin:" + l.Manifest.ID}
}

func (l *Loaded) hSerialRead(ctx context.Context, cs *callState, in []byte) (any, error) {
	if !l.grants.SerialRead {
		return nil, l.deny(ctx, cs, "serial_read_buffer", "serial.read")
	}
	var req struct {
		SessionID string `json:"session_id"`
		FromSeq   uint64 `json:"from_seq"`
		MaxBytes  int    `json:"max_bytes"`
	}
	if err := decode(in, &req); err != nil {
		return nil, err
	}
	if !cs.sessionAllowed(req.SessionID) {
		l.audit(ctx, cs, "plugin.session_denied", "serial_read_buffer", req.SessionID)
		return nil, herr(StatusDenied, "session %q is not bound to this call", req.SessionID)
	}
	if l.e.svc.Serial == nil {
		return nil, herr(StatusUnavailable, "serial service unavailable")
	}
	if req.MaxBytes <= 0 || req.MaxBytes > MaxSerialRead {
		req.MaxBytes = MaxSerialRead
	}
	data, next, err := l.e.svc.Serial.ReadBuffer(ctx, req.SessionID, req.FromSeq, req.MaxBytes)
	if err != nil {
		return nil, mapServiceErr(err)
	}
	if len(data) > req.MaxBytes {
		data = data[len(data)-req.MaxBytes:]
	}
	return map[string]any{"data": data, "next_seq": next}, nil
}

var reHandleRef = regexp.MustCompile(`\{\{secret:([0-9a-f]{24})\}\}`)

// substituteHandles replaces {{secret:<handle>}} references with plaintext.
func (cs *callState) substituteHandles(s string) (string, error) {
	var bad string
	out := reHandleRef.ReplaceAllStringFunc(s, func(m string) string {
		h := reHandleRef.FindStringSubmatch(m)[1]
		v, ok := cs.handles[h]
		if !ok {
			bad = h
			return m
		}
		return string(v)
	})
	if bad != "" {
		return "", herr(StatusInvalid, "unknown or expired secret handle")
	}
	return out, nil
}

func (l *Loaded) hSerialSend(ctx context.Context, cs *callState, in []byte) (any, error) {
	if !l.grants.SerialWrite {
		return nil, l.deny(ctx, cs, "serial_send", "serial.write")
	}
	var req struct {
		SessionID string `json:"session_id"`
		Text      string `json:"text"`
	}
	if err := decode(in, &req); err != nil {
		return nil, err
	}
	if len(req.Text) > MaxSerialSend {
		return nil, herr(StatusTooLarge, "text exceeds %d bytes", MaxSerialSend)
	}
	if !cs.sessionAllowed(req.SessionID) {
		l.audit(ctx, cs, "plugin.session_denied", "serial_send", req.SessionID)
		return nil, herr(StatusDenied, "session %q is not bound to this call", req.SessionID)
	}
	if l.e.svc.Serial == nil {
		return nil, herr(StatusUnavailable, "serial service unavailable")
	}
	text, err := cs.substituteHandles(req.Text)
	if err != nil {
		return nil, err
	}
	if err := l.e.svc.Serial.Send(ctx, req.SessionID, []byte(text), l.principal()); err != nil {
		return nil, mapServiceErr(err)
	}
	return nil, nil
}

// mapServiceErr maps core service errors (contracts.Error codes) to statuses.
func mapServiceErr(err error) error {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		switch ce.Code {
		case contracts.ErrRiskBlocked:
			return herr(StatusRiskBlocked, "%s", ce.Message)
		case contracts.ErrApprovalRequired:
			return herr(StatusApproval, "%s", ce.Message)
		case contracts.ErrNotFound:
			return herr(StatusNotFound, "%s", ce.Message)
		case contracts.ErrInvalid:
			return herr(StatusInvalid, "%s", ce.Message)
		case contracts.ErrTXDenied, contracts.ErrForbidden, contracts.ErrLocked:
			return herr(StatusDenied, "%s", ce.Message)
		case contracts.ErrResourceLimit:
			return herr(StatusQuota, "%s", ce.Message)
		case contracts.ErrUnavailable:
			return herr(StatusUnavailable, "%s", ce.Message)
		}
	}
	return herr(StatusInternal, "%v", err)
}

// BrokerSerial adapts a contracts.Broker for serial_send (Send goes through
// the broker's TX policy pipeline). ReadFn supplies buffer reads; nil makes
// serial_read_buffer return "unavailable".
type BrokerSerial struct {
	Broker contracts.Broker
	ReadFn func(ctx context.Context, sessionID string, fromSeq uint64, maxBytes int) ([]byte, uint64, error)
}

func (b BrokerSerial) ReadBuffer(ctx context.Context, id string, from uint64, max int) ([]byte, uint64, error) {
	if b.ReadFn == nil {
		return nil, 0, contracts.Errf(contracts.ErrUnavailable, "buffer reads not wired")
	}
	return b.ReadFn(ctx, id, from, max)
}

func (b BrokerSerial) Send(ctx context.Context, id string, data []byte, p contracts.Principal) error {
	return b.Broker.Send(ctx, id, contracts.TXRequest{Data: data, Principal: p})
}

// ---- http ----------------------------------------------------------------------

// hostAllowed reports whether host:port matches an allowlist entry.
func hostAllowed(allow []string, hostname, port string) bool {
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))
	for _, a := range allow {
		a = strings.ToLower(a)
		ah, ap := a, ""
		if i := strings.LastIndexByte(a, ':'); i > 0 {
			ah, ap = a[:i], a[i+1:]
		}
		if ap != "" && ap != port {
			continue
		}
		if strings.HasPrefix(ah, "*.") {
			if strings.HasSuffix(hostname, ah[1:]) && len(hostname) > len(ah)-1 {
				return true
			}
			continue
		}
		if ah == hostname {
			return true
		}
	}
	return false
}

func urlAllowed(allow []string, u *url.URL) bool {
	if u.Scheme != "http" && u.Scheme != "https" || u.User != nil {
		return false
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return hostAllowed(allow, u.Hostname(), port)
}

func (l *Loaded) hHTTPFetch(ctx context.Context, cs *callState, in []byte) (any, error) {
	g := l.grants.HTTPOutbound
	if g == nil {
		return nil, l.deny(ctx, cs, "http_fetch", "http.outbound")
	}
	var req struct {
		Method    string            `json:"method"`
		URL       string            `json:"url"`
		Headers   map[string]string `json:"headers"`
		Body      []byte            `json:"body"`
		TimeoutMS int               `json:"timeout_ms"`
	}
	if err := decode(in, &req); err != nil {
		return nil, err
	}
	u, err := url.Parse(req.URL)
	if err != nil || u.Host == "" {
		return nil, herr(StatusInvalid, "invalid url")
	}
	if !urlAllowed(g.Hosts, u) {
		return nil, l.deny(ctx, cs, "http_fetch", "http.outbound:"+u.Host)
	}
	if len(req.Body) > MaxHTTPBody {
		return nil, herr(StatusTooLarge, "body exceeds %d bytes", MaxHTTPBody)
	}
	if req.Method == "" {
		req.Method = http.MethodGet
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return nil, herr(StatusInvalid, "method %q not allowed", req.Method)
	}
	if len(req.Headers) > 32 {
		return nil, herr(StatusInvalid, "too many headers")
	}
	timeout := 10 * time.Second
	if req.TimeoutMS > 0 && time.Duration(req.TimeoutMS)*time.Millisecond < timeout {
		timeout = time.Duration(req.TimeoutMS) * time.Millisecond
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	hr, err := http.NewRequestWithContext(rctx, req.Method, u.String(), bytes.NewReader(req.Body))
	if err != nil {
		return nil, herr(StatusInvalid, "%v", err)
	}
	for k, v := range req.Headers {
		if strings.EqualFold(k, "Host") {
			continue
		}
		v, err := cs.substituteHandles(v)
		if err != nil {
			return nil, err
		}
		hr.Header.Set(k, v)
	}
	base := l.e.svc.HTTPClient
	if base == nil {
		base = &http.Client{Timeout: 10 * time.Second}
	}
	client := *base
	client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if !urlAllowed(g.Hosts, r.URL) {
			return fmt.Errorf("redirect to %s not allowlisted", r.URL.Host)
		}
		return nil
	}
	resp, err := client.Do(hr)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, herr(StatusUnavailable, "request timed out")
		}
		return nil, herr(StatusUnavailable, "request failed: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxHTTPBody+1))
	if err != nil {
		return nil, herr(StatusUnavailable, "read response: %v", err)
	}
	truncated := len(body) > MaxHTTPBody
	if truncated {
		body = body[:MaxHTTPBody]
	}
	hdr := map[string]string{}
	for k := range resp.Header {
		if len(hdr) == 32 {
			break
		}
		hdr[k] = truncate(resp.Header.Get(k), 1024)
	}
	return map[string]any{"status": resp.StatusCode, "headers": hdr, "body": body, "truncated": truncated}, nil
}

// ---- secrets -------------------------------------------------------------------

func (l *Loaded) secretGranted(name string) bool {
	s := l.grants.Secrets
	return s != nil && slices.Contains(s.Names, name)
}

func (l *Loaded) hSecretUse(ctx context.Context, cs *callState, in []byte) (any, error) {
	var req struct {
		Name string `json:"name"`
	}
	if err := decode(in, &req); err != nil {
		return nil, err
	}
	if !l.secretGranted(req.Name) {
		return nil, l.deny(ctx, cs, "secret_use", "secrets:"+req.Name)
	}
	if l.e.svc.Secrets == nil {
		return nil, herr(StatusUnavailable, "secrets service unavailable")
	}
	if len(cs.handles) >= MaxSecretHandle {
		return nil, herr(StatusQuota, "too many secret handles in one call")
	}
	v, err := l.e.svc.Secrets.Resolve(ctx, req.Name)
	if err != nil {
		return nil, mapServiceErr(err)
	}
	if cs.handles == nil {
		cs.handles = map[string][]byte{}
	}
	h := newID()
	cs.handles[h] = v
	return map[string]string{"handle": h}, nil
}

func (l *Loaded) hSecretRead(ctx context.Context, cs *callState, in []byte) (any, error) {
	var req struct {
		Name string `json:"name"`
	}
	if err := decode(in, &req); err != nil {
		return nil, err
	}
	if !l.secretGranted(req.Name) {
		return nil, l.deny(ctx, cs, "secret_read", "secrets:"+req.Name)
	}
	if !l.grants.Secrets.Read {
		return nil, l.deny(ctx, cs, "secret_read", "secrets.read")
	}
	if l.e.svc.Secrets == nil {
		return nil, herr(StatusUnavailable, "secrets service unavailable")
	}
	v, err := l.e.svc.Secrets.Resolve(ctx, req.Name)
	if err != nil {
		return nil, mapServiceErr(err)
	}
	l.audit(ctx, cs, "plugin.secret_read", "secret_read", "secrets:"+req.Name)
	return map[string]any{"value": v}, nil
}

// ---- filesystem ----------------------------------------------------------------

// resolveFS finds the grant covering p (a slash path like "configs/a.txt")
// and returns the grant and the path relative to the grant directory.
func (l *Loaded) resolveFS(p string, write bool) (FSGrant, string, bool) {
	p = strings.TrimPrefix(p, "/")
	if checkRelPath(p) != nil {
		return FSGrant{}, "", false
	}
	var best FSGrant
	found := false
	for _, g := range l.grants.Filesystem {
		if (p == g.Path || strings.HasPrefix(p, g.Path+"/")) && (!write || g.Mode == FSReadWrite) {
			if !found || len(g.Path) > len(best.Path) {
				best, found = g, true
			}
		}
	}
	if !found {
		return FSGrant{}, "", false
	}
	rel := strings.TrimPrefix(strings.TrimPrefix(p, best.Path), "/")
	if rel == "" {
		rel = "."
	}
	return best, rel, true
}

func (l *Loaded) hFSRead(ctx context.Context, cs *callState, in []byte) (any, error) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decode(in, &req); err != nil {
		return nil, err
	}
	g, rel, ok := l.resolveFS(req.Path, false)
	if !ok {
		return nil, l.deny(ctx, cs, "fs_read", "filesystem:"+req.Path)
	}
	b, err := readInRoot(filepath.Join(l.e.svc.FileRoot, filepath.FromSlash(g.Path)), rel)
	if err != nil {
		return nil, err
	}
	return map[string]any{"data": b}, nil
}

func readInRoot(dir, rel string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, herr(StatusUnavailable, "open grant dir: %v", err)
	}
	defer root.Close()
	f, err := root.Open(filepath.FromSlash(rel))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, herr(StatusNotFound, "file not found")
		}
		return nil, herr(StatusDenied, "open: %v", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, herr(StatusInvalid, "not a regular file")
	}
	if st.Size() > MaxFileBytes {
		return nil, herr(StatusTooLarge, "file exceeds %d bytes", MaxFileBytes)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, herr(StatusInternal, "read: %v", err)
	}
	if len(b) > MaxFileBytes {
		return nil, herr(StatusTooLarge, "file exceeds %d bytes", MaxFileBytes)
	}
	return b, nil
}

func (l *Loaded) hFSWrite(ctx context.Context, cs *callState, in []byte) (any, error) {
	var req struct {
		Path string `json:"path"`
		Data []byte `json:"data"`
	}
	if err := decode(in, &req); err != nil {
		return nil, err
	}
	g, rel, ok := l.resolveFS(req.Path, true)
	if !ok || rel == "." {
		return nil, l.deny(ctx, cs, "fs_write", "filesystem:"+req.Path+":rw")
	}
	if len(req.Data) > MaxFileBytes {
		return nil, herr(StatusTooLarge, "data exceeds %d bytes", MaxFileBytes)
	}
	root, err := os.OpenRoot(filepath.Join(l.e.svc.FileRoot, filepath.FromSlash(g.Path)))
	if err != nil {
		return nil, herr(StatusUnavailable, "open grant dir: %v", err)
	}
	defer root.Close()
	if d := path.Dir(rel); d != "." {
		if err := root.MkdirAll(filepath.FromSlash(d), 0o750); err != nil {
			return nil, herr(StatusDenied, "mkdir: %v", err)
		}
	}
	tmp := rel + ".tmp-" + newID()[:8]
	f, err := root.OpenFile(filepath.FromSlash(tmp), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return nil, herr(StatusDenied, "create: %v", err)
	}
	_, werr := f.Write(req.Data)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = root.Remove(filepath.FromSlash(tmp))
		return nil, herr(StatusInternal, "write failed")
	}
	if err := root.Rename(filepath.FromSlash(tmp), filepath.FromSlash(rel)); err != nil {
		_ = root.Remove(filepath.FromSlash(tmp))
		return nil, herr(StatusDenied, "rename: %v", err)
	}
	return nil, nil
}

func (l *Loaded) hDataRead(ctx context.Context, cs *callState, in []byte) (any, error) {
	var req struct {
		Name string `json:"name"`
	}
	if err := decode(in, &req); err != nil {
		return nil, err
	}
	if !slices.Contains(l.Manifest.Data, req.Name) {
		return nil, herr(StatusNotFound, "data file %q not declared in manifest", req.Name)
	}
	b, err := readInRoot(l.dir, req.Name)
	if err != nil {
		return nil, err
	}
	return map[string]any{"data": b}, nil
}

// ---- events --------------------------------------------------------------------

var (
	reEventType = regexp.MustCompile(`^[a-z0-9_][a-z0-9_.-]{0,63}$`)
	severities  = map[string]bool{"debug": true, "info": true, "notice": true, "warning": true, "error": true, "critical": true}
)

func (l *Loaded) hEmitEvent(ctx context.Context, cs *callState, in []byte) (any, error) {
	var req struct {
		Type      string         `json:"type"`
		Severity  string         `json:"severity"`
		Message   string         `json:"message"`
		SessionID string         `json:"session_id"`
		Data      map[string]any `json:"data"`
	}
	if err := decode(in, &req); err != nil {
		return nil, err
	}
	if !reEventType.MatchString(req.Type) {
		return nil, herr(StatusInvalid, "invalid event type")
	}
	if req.Severity == "" {
		req.Severity = "info"
	}
	if !severities[req.Severity] {
		return nil, herr(StatusInvalid, "invalid severity")
	}
	if len(req.Data) > 32 {
		return nil, herr(StatusInvalid, "too many data fields")
	}
	if req.SessionID != "" && !cs.sessionAllowed(req.SessionID) {
		return nil, herr(StatusDenied, "session %q is not bound to this call", req.SessionID)
	}
	if l.e.svc.Events == nil {
		return nil, herr(StatusUnavailable, "event service unavailable")
	}
	data := map[string]any{}
	for k, v := range req.Data {
		data[k] = v
	}
	data["plugin_id"] = l.Manifest.ID
	ev := contracts.Event{ID: newID(), TS: contracts.Now(), Severity: req.Severity, Category: "plugin",
		Type: "plugin." + l.Manifest.ID + "." + req.Type, Message: truncate(req.Message, 1024),
		SessionID: req.SessionID, Source: contracts.SourcePlugin, Data: data}
	if err := l.e.svc.Events.Publish(ctx, ev); err != nil {
		return nil, mapServiceErr(err)
	}
	return nil, nil
}

// ---- kv ------------------------------------------------------------------------

func (l *Loaded) hKVGet(ctx context.Context, cs *callState, in []byte) (any, error) {
	var req struct {
		Key string `json:"key"`
	}
	if err := decode(in, &req); err != nil {
		return nil, err
	}
	v, ok := l.kv.Get(req.Key)
	return map[string]any{"value": v, "found": ok}, nil
}

func (l *Loaded) hKVSet(ctx context.Context, cs *callState, in []byte) (any, error) {
	var req struct {
		Key    string `json:"key"`
		Value  []byte `json:"value"`
		Delete bool   `json:"delete"`
	}
	if err := decode(in, &req); err != nil {
		return nil, err
	}
	if req.Delete {
		return nil, l.kv.Delete(req.Key)
	}
	return nil, l.kv.Set(req.Key, req.Value)
}
