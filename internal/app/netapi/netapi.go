// Package netapi exposes the host agent's network interface, tool, service
// and packet-capture API on the public REST API (/api/v1/network,
// /api/v1/services, /api/v1/pcap, /api/v1/captures) and as MCP tools, and
// converts console text dumps to PCAP files (requirements §46–§56).
//
// REST routes are an explicit table: every public method+pattern maps to
// one agent path, authorization action and set of forwarded query keys;
// nothing else reaches the agent. Request bodies are bounded (1 MiB),
// responses (including NDJSON tool streams and pcap downloads) are streamed
// without buffering, and agent error envelopes are passed through with the
// agent's status. Every request carries the end-user principal and the
// management-peer context of ADR-027 (X-CSD-Mgmt-Peers), so the agent can
// hold changes to the interface carrying a management session for
// confirmation; such pending transactions are returned unchanged and
// confirmed/reverted only by explicit calls.
package netapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/pcapconv"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Limits.
const (
	// MaxBody bounds proxied request bodies.
	MaxBody = restx.DefaultMaxBody
	// DefaultMaxConvertInput bounds console text read for one conversion.
	DefaultMaxConvertInput = 16 << 20
	// DefaultConvertTimeout bounds one conversion.
	DefaultConvertTimeout = 2 * time.Minute
	// DefaultMaxConversions bounds concurrent conversions.
	DefaultMaxConversions = 2
	// maxErrorBody bounds an agent error body read for relaying.
	maxErrorBody = 64 << 10
)

// Deps wires the handler. A nil Agent makes agent-backed routes answer 503
// unavailable (details.component "agent"); a nil Files or Logs does the
// same for conversions (component "files" / "broker").
type Deps struct {
	Agent *agentclient.Client
	// Files stores conversion results under "pcap/" (pass *files.Manager).
	Files FileStore
	// Logs exports session log ranges (pass *brokerclient.Client).
	Logs LogExporter
	// Converters is the console→pcap parser registry (nil = pcapconv.Default).
	Converters *pcapconv.Registry
	Authz      authz.Authorizer
	// MgmtPeers optionally returns the remote addresses of every currently
	// attached Web/REST/MCP client (ADR-027). The requesting client's own
	// address is always included.
	MgmtPeers func() []string
	// Secrets stores one-time plaintext Wi-Fi passphrases in the vault
	// (kind wifi_psk); SecretResolver resolves passphrase_ref values
	// (pass *adminapi.Resolver). A request carrying a passphrase while
	// either is nil fails with 503 unavailable, details.component "vault".
	Secrets        SecretWriter
	SecretResolver SecretResolver
	// FallbackUI stores the app-side "serve_ui" opt-in of the Wi-Fi
	// fallback AP (roaming); nil = the opt-in cannot be set (503
	// component "settings") and FallbackAPHost is never ok.
	FallbackUI FallbackUIStore
	Logger     *slog.Logger
	Now        func() time.Time

	MaxConvertInput int64         // default DefaultMaxConvertInput
	ConvertTimeout  time.Duration // default DefaultConvertTimeout
	MaxConversions  int           // default DefaultMaxConversions
}

// Handler serves the network, services and pcap REST routes.
type Handler struct {
	d       Deps
	log     *slog.Logger
	now     func() time.Time
	convSem chan struct{}
	routes  []route
}

// New validates d and returns a Handler.
func New(d Deps) (*Handler, error) {
	if d.Converters == nil {
		d.Converters = pcapconv.Default
	}
	if d.MaxConvertInput <= 0 {
		d.MaxConvertInput = DefaultMaxConvertInput
	}
	if d.ConvertTimeout <= 0 {
		d.ConvertTimeout = DefaultConvertTimeout
	}
	if d.MaxConversions <= 0 {
		d.MaxConversions = DefaultMaxConversions
	}
	h := &Handler{d: d, log: d.Logger, now: d.Now, convSem: make(chan struct{}, d.MaxConversions)}
	if h.log == nil {
		h.log = slog.Default()
	}
	if h.now == nil {
		h.now = time.Now
	}
	h.routes = routeTable()
	return h, nil
}

// route maps one public endpoint to one agent endpoint.
type route struct {
	method string
	public string   // path under /api/v1, with {param}s
	agent  string   // path under /agent/v1, with the same {param}s
	action string   // authorization action
	id     string   // path parameter used as the authz resource id
	query  []string // forwarded query keys
	body   bool     // forwards the request body
	tool   bool     // tool body translation (target/interface aliases)
	stream bool     // download/long-poll: no overall deadline
	// Wi-Fi passphrase handling (wifi.go, wifi_routes.go).
	secrets    secretMode // request passphrase/passphrase_ref handling
	secretKey  string     // plaintext field ("" = "passphrase"); ref = <key>_ref
	keepRef    bool       // forward <key>_ref next to the plaintext
	dropSecret bool       // store the passphrase in the vault, never forward it
	ap         apMode     // AP profile id source (deterministic vault name)
	autoLookup bool       // no passphrase given: use the AP profile's stored one
	roaming    bool       // roaming: app-side serve_ui handling
	scrub      bool       // buffer and scrub the response
	rawQuery   bool       // forward query keys as named (no interface→iface)
	alt        string     // fallback agent path on 404 (preferred for wtx- ids)
}

// Authorization actions (mirroring the agent's own actions).
const (
	ActNetworkRead   = "network.read"
	ActNetworkWrite  = "network.write"
	ActNetworkTools  = "network.tools"
	ActServicesRead  = "services.read"
	ActServicesWrite = "services.write"
	ActPcapRead      = "pcap.read"
	ActPcapWrite     = "pcap.write"
	ActPcapConvert   = "pcap.convert"
)

func routeTable() []route {
	const nr, nw, nt = ActNetworkRead, ActNetworkWrite, ActNetworkTools
	const sr, sw = ActServicesRead, ActServicesWrite
	const pr, pw = ActPcapRead, ActPcapWrite
	rev := []string{"revert_after"}
	rt := []route{
		// Interfaces and management-guarded changes (agent API.md "Network interfaces").
		{method: "GET", public: "/network/interfaces", agent: "/network/interfaces", action: nr},
		{method: "GET", public: "/network/interfaces/{name}", agent: "/network/interfaces/{name}", action: nr, id: "name"},
		{method: "PUT", public: "/network/interfaces/{name}/static", agent: "/network/interfaces/{name}/static", action: nw, id: "name", body: true},
		{method: "POST", public: "/network/interfaces/{name}/dhcp", agent: "/network/interfaces/{name}/dhcp", action: nw, id: "name", body: true},
		{method: "DELETE", public: "/network/interfaces/{name}/dhcp", agent: "/network/interfaces/{name}/dhcp", action: nw, id: "name", query: rev},
		{method: "PUT", public: "/network/interfaces/{name}/link", agent: "/network/interfaces/{name}/link", action: nw, id: "name", body: true},
		{method: "POST", public: "/network/vlans", agent: "/network/vlans", action: nw, body: true},
		{method: "DELETE", public: "/network/vlans/{name}", agent: "/network/vlans/{name}", action: nw, id: "name", query: rev},
		// Transactions: interface ("tx-…") and Wi-Fi ("wtx-…") ids share the
		// public paths; wtx- ids go to the Wi-Fi tree first, and a 404 from
		// one tree retries the other. GET /network/transactions merges both
		// lists (listTransactions).
		{method: "GET", public: "/network/transactions/{id}", agent: "/network/transactions/{id}", alt: "/network/wifi/transactions/{id}", action: nr, id: "id"},
		{method: "POST", public: "/network/transactions/{id}/confirm", agent: "/network/transactions/{id}/confirm", alt: "/network/wifi/transactions/{id}/confirm", action: nw, id: "id"},
		{method: "POST", public: "/network/transactions/{id}/revert", agent: "/network/transactions/{id}/revert", alt: "/network/wifi/transactions/{id}/revert", action: nw, id: "id"},
		// docs/06 §5.11 names for the same transactions.
		{method: "GET", public: "/network/changes/{id}", agent: "/network/transactions/{id}", alt: "/network/wifi/transactions/{id}", action: nr, id: "id"},
		{method: "POST", public: "/network/changes/{id}/confirm", agent: "/network/transactions/{id}/confirm", alt: "/network/wifi/transactions/{id}/confirm", action: nw, id: "id"},
		{method: "POST", public: "/network/changes/{id}/revert", agent: "/network/transactions/{id}/revert", alt: "/network/wifi/transactions/{id}/revert", action: nw, id: "id"},
		// Tools.
		{method: "POST", public: "/network/tools/ping", agent: "/network/tools/ping", action: nt, body: true, tool: true, query: []string{"stream"}},
		{method: "POST", public: "/network/tools/traceroute", agent: "/network/tools/traceroute", action: nt, body: true, tool: true, query: []string{"stream"}},
		{method: "POST", public: "/network/tools/dns", agent: "/network/tools/dns", action: nt, body: true, tool: true, query: []string{"stream"}},
		{method: "POST", public: "/network/tools/tcp-test", agent: "/network/tools/tcp-test", action: nt, body: true, tool: true},
		{method: "GET", public: "/network/tools/neighbors", agent: "/network/tools/neighbors", action: nr, query: []string{"iface", "interface"}},

		// Services.
		{method: "GET", public: "/services", agent: "/services", action: sr},
		{method: "GET", public: "/services/ntp", agent: "/services/ntp", action: sr},
		{method: "PUT", public: "/services/ntp/config", agent: "/services/ntp/config", action: sw, body: true},
		{method: "PUT", public: "/services/ntp/timezone", agent: "/services/ntp/timezone", action: sw, body: true},
		{method: "GET", public: "/services/nat", agent: "/services/nat", action: sr},
		{method: "POST", public: "/services/nat", agent: "/services/nat", action: sw, body: true},
		{method: "GET", public: "/services/nat/ruleset", agent: "/services/nat/ruleset", action: sr},
		{method: "GET", public: "/services/nat/{id}", agent: "/services/nat/{id}", action: sr, id: "id"},
		{method: "DELETE", public: "/services/nat/{id}", agent: "/services/nat/{id}", action: sw, id: "id"},
		{method: "GET", public: "/services/dnsmasq/{id}/leases", agent: "/services/dnsmasq/{id}/leases", action: sr, id: "id"},
		{method: "GET", public: "/services/syslog/receivers", agent: "/services/syslog/receivers", action: sr},
		{method: "GET", public: "/services/syslog/receivers/{id}", agent: "/services/syslog/receivers/{id}", action: sr, id: "id"},
		{method: "PUT", public: "/services/syslog/receivers/{id}", agent: "/services/syslog/receivers/{id}", action: sw, id: "id", body: true},
		{method: "DELETE", public: "/services/syslog/receivers/{id}", agent: "/services/syslog/receivers/{id}", action: sw, id: "id"},
		{method: "POST", public: "/services/syslog/receivers/{id}/start", agent: "/services/syslog/receivers/{id}/start", action: sw, id: "id"},
		{method: "POST", public: "/services/syslog/receivers/{id}/stop", agent: "/services/syslog/receivers/{id}/stop", action: sw, id: "id"},
		{method: "GET", public: "/services/syslog/stats", agent: "/services/syslog/stats", action: sr},
		{method: "GET", public: "/services/syslog/messages", agent: "/services/syslog/messages", action: sr, query: []string{"since", "limit", "wait"}},

		// Packet capture (agent /pcap).
		{method: "GET", public: "/pcap/limits", agent: "/pcap/limits", action: pr},
		{method: "POST", public: "/pcap/validate-filter", agent: "/pcap/validate-filter", action: pr, body: true},
		{method: "GET", public: "/pcap/rings", agent: "/pcap/rings", action: pr},
		{method: "POST", public: "/pcap/rings", agent: "/pcap/rings", action: pw, body: true},
		{method: "GET", public: "/pcap/rings/{id}", agent: "/pcap/rings/{id}", action: pr, id: "id"},
		{method: "POST", public: "/pcap/rings/{id}/trigger", agent: "/pcap/rings/{id}/trigger", action: pw, id: "id"},
		{method: "POST", public: "/pcap/rings/{id}/stop", agent: "/pcap/rings/{id}/stop", action: pw, id: "id"},
		{method: "DELETE", public: "/pcap/rings/{id}", agent: "/pcap/rings/{id}", action: pw, id: "id"},
		{method: "GET", public: "/pcap/files", agent: "/pcap/files", action: pr},
		{method: "GET", public: "/pcap/files/{name}", agent: "/pcap/files/{name}", action: pr, id: "name", stream: true},
		{method: "DELETE", public: "/pcap/files/{name}", agent: "/pcap/files/{name}", action: pw, id: "name"},
	}
	// Services with the same CRUD shape.
	for _, s := range []string{"dnsmasq", "wifiap", "service-ap"} {
		b := "/services/" + s
		// Access points: passphrase handling on create/secret (the agent
		// rejects unknown fields, so passphrase_ref is not forwarded) and
		// scrubbed responses.
		ap, sec := s != "dnsmasq", secretNone
		if ap {
			sec = secretOne
		}
		rt = append(rt,
			route{method: "GET", public: b, agent: b, action: sr, scrub: ap},
			route{method: "POST", public: b, agent: b, action: sw, body: true, secrets: sec, scrub: ap},
			route{method: "GET", public: b + "/{id}", agent: b + "/{id}", action: sr, id: "id", scrub: ap},
			route{method: "DELETE", public: b + "/{id}", agent: b + "/{id}", action: sw, id: "id", scrub: ap},
		)
		if ap {
			rt = append(rt, route{method: "POST", public: b + "/{id}/secret", agent: b + "/{id}/secret", action: sw, id: "id", body: true, secrets: sec, scrub: true})
		}
	}
	rt = append(rt, apProfileRoutes()...)
	rt = append(rt, wifiRoutes()...)
	// Captures: canonical /pcap/captures (docs/06 §5.9) and the /captures alias.
	for _, b := range []string{"/pcap/captures", "/captures"} {
		rt = append(rt,
			route{method: "GET", public: b, agent: "/pcap/captures", action: pr},
			route{method: "POST", public: b, agent: "/pcap/captures", action: pw, body: true},
			route{method: "GET", public: b + "/{id}", agent: "/pcap/captures/{id}", action: pr, id: "id"},
			route{method: "POST", public: b + "/{id}/stop", agent: "/pcap/captures/{id}/stop", action: pw, id: "id"},
			route{method: "DELETE", public: b + "/{id}", agent: "/pcap/captures/{id}", action: pw, id: "id", query: []string{"keep_file"}},
			route{method: "GET", public: b + "/{id}/file", agent: "/pcap/captures/{id}/file", action: pr, id: "id", stream: true},
			route{method: "GET", public: b + "/{id}/download", agent: "/pcap/captures/{id}/file", action: pr, id: "id", stream: true},
			// Only rings keep a pre-trigger window; trigger maps to the ring.
			route{method: "POST", public: b + "/{id}/trigger", agent: "/pcap/rings/{id}/trigger", action: pw, id: "id"},
		)
	}
	return rt
}

// Routes returns the route map as "METHOD /api/v1/..." → "/agent/v1/..."
// (documentation and tests).
func (h *Handler) Routes() map[string]string {
	m := make(map[string]string, len(h.routes))
	for _, rt := range h.routes {
		m[rt.method+" /api/v1"+rt.public] = "/agent/v1" + rt.agent
	}
	return m
}

// Register mounts every route on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	for _, rt := range h.routes {
		mux.HandleFunc(rt.method+" /api/v1"+rt.public, h.proxy(rt))
	}
	mux.HandleFunc("GET /api/v1/network/transactions", h.listTransactions)
	mux.HandleFunc("GET /api/v1/pcap/converters", h.listConverters)
	mux.HandleFunc("POST /api/v1/pcap/conversions", h.createConversion)
	mux.HandleFunc("POST /api/v1/captures/convert", h.convertCapture)
	mux.HandleFunc("POST /api/v1/pcap/captures/convert", h.convertCapture)
	mux.HandleFunc("POST /api/v1/pcap/convert", h.convertCapture)
}

var (
	paramRe   = regexp.MustCompile(`\{([A-Za-z_]+)\}`)
	segmentRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
)

// validSegment reports whether a path value may be substituted into an
// agent path (the agent validates again, stricter, per kind).
func validSegment(s string) bool { return segmentRe.MatchString(s) && !strings.Contains(s, "..") }

func unavailable(component, reason string) *contracts.Error {
	return &contracts.Error{Code: contracts.ErrUnavailable, Message: component + " unavailable",
		Details: map[string]any{"component": component, "reason": reason}}
}

// agentPath substitutes the validated, escaped path values of r into tmpl.
func agentPath(tmpl string, r *http.Request) (string, error) {
	var bad error
	out := paramRe.ReplaceAllStringFunc(tmpl, func(m string) string {
		name := m[1 : len(m)-1]
		v := r.PathValue(name)
		if !validSegment(v) {
			bad = restx.InvalidField(name, "invalid identifier")
			return ""
		}
		return url.PathEscape(v)
	})
	if bad != nil {
		return "", bad
	}
	return "/agent/v1" + out, nil
}

// peers returns the validated management peers for a request from remote.
func (h *Handler) peers(remote string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, 4)
	add := func(s string) {
		if len(out) >= agentclient.MaxMgmtPeers {
			return
		}
		if host, _, err := net.SplitHostPort(s); err == nil {
			s = host
		}
		a, err := netip.ParseAddr(strings.Trim(s, "[]"))
		if err != nil {
			return
		}
		v := a.WithZone("").Unmap().String()
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	add(remote)
	if h.d.MgmtPeers != nil {
		for _, p := range h.d.MgmtPeers() {
			add(p)
		}
	}
	return out
}

// callContext attaches the principal and management context to ctx.
func (h *Handler) callContext(ctx context.Context, p contracts.Principal, r *http.Request) context.Context {
	remote := p.Remote
	cc := agentclient.CallContext{Principal: &p}
	if r != nil {
		if remote == "" {
			remote = r.RemoteAddr
		}
		if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && la != nil {
			cc.MgmtListener = la.String()
		}
		cc.RequestID = r.Header.Get(agentclient.HeaderRequestID)
	}
	cc.MgmtPeers = h.peers(remote)
	return agentclient.WithCall(ctx, cc)
}

// forwardedRequestHeaders are copied from the client to the agent.
var forwardedRequestHeaders = []string{"Accept", "Range", "If-Range", "If-Modified-Since", "Idempotency-Key"}

// forwardedResponseHeaders are copied from the agent to the client.
var forwardedResponseHeaders = []string{"Content-Type", "Content-Length", "Content-Disposition", "Content-Range",
	"Accept-Ranges", "Last-Modified", "ETag", "Retry-After"}

func (h *Handler) proxy(rt route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := ""
		if rt.id != "" {
			id = r.PathValue(rt.id)
		}
		p, ok := restx.Allow(h.d.Authz, w, r, rt.action, id)
		if !ok {
			return
		}
		if h.d.Agent == nil {
			restx.WriteError(w, unavailable("agent", "agent not configured"))
			return
		}
		ap, err := agentPath(rt.agent, r)
		if err != nil {
			restx.WriteError(w, err)
			return
		}
		var body io.Reader
		var sc *secretCall
		hdr := http.Header{}
		if rt.body {
			b, ok := readBody(w, r)
			if !ok {
				return
			}
			if rt.secrets != secretNone {
				sc = &secretCall{}
				// Runs after resp.Body.Close (deferred later): the transport
				// is done with the request body by then.
				defer sc.done()
			}
			if ct := r.Header.Get("Content-Type"); len(bytes.TrimSpace(b)) > 0 && !strings.HasPrefix(ct, "application/json") {
				// Same rule as restx.Decode: no simple (CSRF-able) content types.
				restx.WriteError(w, restx.Invalid("Content-Type must be application/json"))
				return
			}
			if rt.tool {
				if b, err = translateToolBody(b, rt.agent); err != nil {
					restx.WriteError(w, err)
					return
				}
			}
			if sc != nil && len(bytes.TrimSpace(b)) > 0 {
				if b, err = h.applySecrets(r.Context(), rt, r, b, sc); err != nil {
					restx.WriteError(w, withStoredRefs(err, sc))
					return
				}
			}
			if len(b) > 0 {
				body = bytes.NewReader(b)
				hdr.Set("Content-Type", "application/json")
			}
		}
		for _, k := range forwardedRequestHeaders {
			if v := r.Header.Get(k); v != "" {
				hdr.Set(k, v)
			}
		}
		q := url.Values{}
		for _, k := range rt.query {
			if v, ok := r.URL.Query()[k]; ok && len(v) > 0 {
				ak := k
				if k == "interface" && !rt.rawQuery {
					ak = "iface"
				}
				q.Set(ak, v[0])
			}
		}
		ctx := h.callContext(r.Context(), p, r)
		if !rt.stream {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, agentclient.MaxToolDuration)
			defer cancel()
		}
		if rt.stream || rt.tool {
			// Long tool runs and downloads must not hit a server write deadline.
			_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		}
		alt := ""
		if rt.alt != "" { // body-less transaction routes only
			if alt, err = agentPath(rt.alt, r); err != nil {
				restx.WriteError(w, err)
				return
			}
			if strings.HasPrefix(id, wifiTxPrefix) {
				ap, alt = alt, ap
			}
		}
		resp, err := h.d.Agent.Do(ctx, rt.method, ap, q, hdr, body)
		if err == nil && alt != "" && resp.StatusCode == http.StatusNotFound {
			resp.Body.Close()
			resp, err = h.d.Agent.Do(ctx, rt.method, alt, q, hdr, nil)
		}
		if err != nil {
			restx.WriteError(w, withStoredRefs(err, sc))
			return
		}
		defer resp.Body.Close()
		if rt.scrub {
			h.relayScrubbed(w, r, resp, rt, sc)
			return
		}
		relay(w, resp)
	}
}

// readBody reads at most MaxBody bytes; over the limit it writes 413.
func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if r.Body == nil {
		return nil, true
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, MaxBody+1))
	if err != nil {
		restx.WriteError(w, restx.Invalid("read body: "+err.Error()))
		return nil, false
	}
	if len(b) > MaxBody {
		restx.WriteJSON(w, http.StatusRequestEntityTooLarge, map[string]*contracts.Error{"error": restx.Invalid("request body too large")})
		return nil, false
	}
	return b, true
}

// relay copies an agent response to w: error envelopes keep the agent's
// status; success bodies are streamed with a flush after every chunk so
// NDJSON tool events reach the client as they happen.
func relay(w http.ResponseWriter, resp *http.Response) {
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		var env struct {
			Error *contracts.Error `json:"error"`
		}
		if json.Unmarshal(b, &env) == nil && env.Error != nil && env.Error.Code != "" {
			if v := resp.Header.Get("Retry-After"); v != "" {
				w.Header().Set("Retry-After", v)
			}
			restx.WriteJSON(w, resp.StatusCode, env)
			return
		}
		restx.WriteError(w, agentclient.ErrorFrom(resp.StatusCode, resp.Status, b))
		return
	}
	for _, k := range forwardedResponseHeaders {
		if v := resp.Header.Get(k); v != "" {
			w.Header().Set(k, v)
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	if resp.StatusCode == http.StatusNoContent {
		return
	}
	rc := http.NewResponseController(w)
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			_ = rc.Flush()
		}
		if err != nil {
			return
		}
	}
}

// translateToolBody accepts the public field names of docs/06 §5.11
// (target, interface) next to the agent's (host, iface), requires an
// explicit interface for ping/traceroute/dns/tcp-test ("auto" = kernel
// route lookup, sent as no interface) and re-encodes the object.
func translateToolBody(b []byte, agent string) ([]byte, error) {
	m := map[string]json.RawMessage{}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, restx.Invalid("request body required")
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, restx.Invalid("invalid JSON: " + err.Error())
	}
	rename := func(from, to string) error {
		v, ok := m[from]
		if !ok {
			return nil
		}
		if _, dup := m[to]; dup {
			return restx.InvalidField(from, "give either "+from+" or "+to)
		}
		m[to] = v
		delete(m, from)
		return nil
	}
	if !strings.HasSuffix(agent, "/dns") {
		if err := rename("target", "host"); err != nil {
			return nil, err
		}
	}
	if err := rename("interface", "iface"); err != nil {
		return nil, err
	}
	raw, ok := m["iface"]
	if !ok {
		return nil, restx.InvalidField("interface", `required (an interface name, or "auto" for the route lookup)`)
	}
	var iface string
	if err := json.Unmarshal(raw, &iface); err != nil || iface == "" {
		return nil, restx.InvalidField("interface", "must be a non-empty string")
	}
	if iface == "auto" {
		delete(m, "iface")
	}
	return json.Marshal(m)
}

// errNotConfigured is returned by MCP/adapters when no agent is wired.
var errNotConfigured = unavailable("agent", "agent not configured")

// isCode reports whether err is a *contracts.Error with code.
func isCode(err error, code contracts.ErrorCode) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == code
}
