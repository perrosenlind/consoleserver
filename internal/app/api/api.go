// Package api implements the public REST API of csd-app under /api/v1
// (docs/02-interfaces.md §5, ADR-006).
package api

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

//go:embed openapi.yaml
var openAPIDoc []byte

// OpenAPI returns the embedded OpenAPI 3.1 document.
func OpenAPI() []byte { return openAPIDoc }

// Limits bounds request handling. Zero values select defaults.
type Limits struct {
	MaxBodyBytes    int64         // default 1 MiB
	MaxInputBytes   int           // decoded TX payload per request, default 64 KiB
	MaxOutputBytes  int           // output long-poll max_bytes ceiling, default 1 MiB
	MaxOutputWait   time.Duration // output long-poll wait ceiling, default 60s
	DefaultPageSize int           // default 100
	MaxPageSize     int           // default 1000
}

func (l *Limits) defaults() {
	if l.MaxBodyBytes <= 0 {
		l.MaxBodyBytes = 1 << 20
	}
	if l.MaxInputBytes <= 0 {
		l.MaxInputBytes = 64 << 10
	}
	if l.MaxOutputBytes <= 0 {
		l.MaxOutputBytes = 1 << 20
	}
	if l.MaxOutputWait <= 0 {
		l.MaxOutputWait = 60 * time.Second
	}
	if l.DefaultPageSize <= 0 {
		l.DefaultPageSize = 100
	}
	if l.MaxPageSize <= 0 {
		l.MaxPageSize = 1000
	}
}

// Deps are the API's collaborators. Broker is required; nil repos are
// replaced by in-memory implementations.
type Deps struct {
	Broker    contracts.Broker
	Logs      LogExporter // default: Broker if it implements LogExporter
	Agent     Agent       // optional; USB endpoints return unavailable without it
	Adapters  AdapterRepo
	Devices   DeviceRepo
	Groups    GroupRepo
	Bookmarks BookmarkRepo
	Events    EventRepo
	Authz     authz.Authorizer // default AllowAll
	Health    map[string]HealthFunc
	Idem      *IdempotencyCache
	Logger    *slog.Logger
	Version   string
	Limits    Limits
}

// API is the /api/v1 handler.
type API struct {
	d       Deps
	log     *slog.Logger
	mux     *http.ServeMux
	handler http.Handler
	started time.Time
}

// New builds the API.
func New(d Deps) *API {
	if d.Broker == nil {
		panic("api: Broker is required")
	}
	if d.Logs == nil {
		if le, ok := d.Broker.(LogExporter); ok {
			d.Logs = le
		}
	}
	if d.Adapters == nil {
		d.Adapters = NewMemAdapterRepo()
	}
	if d.Devices == nil {
		d.Devices = NewMemDeviceRepo()
	}
	if d.Groups == nil {
		d.Groups = NewMemGroupRepo()
	}
	if d.Bookmarks == nil {
		d.Bookmarks = NewMemBookmarkRepo()
	}
	if d.Events == nil {
		d.Events = NewMemEventRepo(0)
	}
	if d.Authz == nil {
		d.Authz = authz.AllowAll{}
	}
	if d.Idem == nil {
		d.Idem = NewIdempotencyCache(1024, 24*time.Hour)
	}
	if d.Logger == nil {
		d.Logger = slog.Default()
	}
	if d.Version == "" {
		d.Version = "dev"
	}
	d.Limits.defaults()
	a := &API{d: d, log: d.Logger.With("component", "api"), mux: http.NewServeMux(), started: time.Now()}
	a.routes()
	a.handler = authz.Middleware(a.limitBody(d.Idem.Middleware(a.mux)))
	return a
}

// Deps returns the effective dependencies (with defaults filled in), so the
// server can share repos with MCP.
func (a *API) Deps() Deps { return a.d }

// ServeHTTP implements http.Handler for paths under /api/v1/.
func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) { a.handler.ServeHTTP(w, r) }

func (a *API) limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(w, r.Body, a.d.Limits.MaxBodyBytes)
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) routes() {
	m := a.mux
	h := func(pattern string, fn http.HandlerFunc) { m.HandleFunc(pattern, fn) }

	h("GET /api/v1/health", a.health)
	h("GET /api/v1/system/info", a.systemInfo)
	h("GET /api/v1/openapi.yaml", a.openapi)

	h("GET /api/v1/adapters", a.listAdapters)
	h("GET /api/v1/adapters/{id}", a.getAdapter)
	h("PATCH /api/v1/adapters/{id}", a.patchAdapter)
	h("POST /api/v1/adapters/{id}/identify", a.identifyAdapter)
	h("GET /api/v1/usb/topology", a.usbTopology)

	h("GET /api/v1/devices", a.listDevices)
	h("POST /api/v1/devices", a.createDevice)
	h("GET /api/v1/devices/{id}", a.getDevice)
	h("PATCH /api/v1/devices/{id}", a.patchDevice)
	h("DELETE /api/v1/devices/{id}", a.deleteDevice)

	h("GET /api/v1/groups", a.listGroups)
	h("POST /api/v1/groups", a.createGroup)
	h("GET /api/v1/groups/{id}", a.getGroup)
	h("PATCH /api/v1/groups/{id}", a.patchGroup)
	h("DELETE /api/v1/groups/{id}", a.deleteGroup)

	h("GET /api/v1/sessions", a.listSessions)
	h("POST /api/v1/sessions", a.openSession)
	h("GET /api/v1/sessions/{id}", a.getSession)
	h("DELETE /api/v1/sessions/{id}", a.closeSession)
	h("POST /api/v1/sessions/{id}/input", a.sendInput)
	h("GET /api/v1/sessions/{id}/output", a.readOutput)
	h("POST /api/v1/sessions/{id}/resize", a.resize)
	h("PUT /api/v1/sessions/{id}/tx-mode", a.setTXMode)
	h("POST /api/v1/sessions/{id}/config-lock", a.acquireLock)
	h("PUT /api/v1/sessions/{id}/config-lock", a.heartbeatLock)
	h("DELETE /api/v1/sessions/{id}/config-lock", a.releaseLock)
	h("POST /api/v1/sessions/{id}/config-lock/force-release", a.forceReleaseLock)
	h("POST /api/v1/sessions/{id}/config-lock/force-takeover", a.forceTakeoverLock)
	h("PUT /api/v1/sessions/{id}/settings", a.applySettings)
	h("PUT /api/v1/sessions/{id}/lines", a.setLines)
	h("POST /api/v1/sessions/{id}/break", a.sendBreak)
	h("PUT /api/v1/sessions/{id}/logging", a.setLogging)
	h("GET /api/v1/sessions/{id}/bookmarks", a.listBookmarks)
	h("POST /api/v1/sessions/{id}/bookmarks", a.addBookmark)
	h("GET /api/v1/sessions/{id}/log", a.downloadLog)

	h("GET /api/v1/events", a.listEvents)

	h("/api/v1/", func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, contracts.Errf(contracts.ErrNotFound, "no such endpoint: "+r.Method+" "+r.URL.Path))
	})
}

// allow runs the authorization hook; it writes the error and returns false
// when denied.
func (a *API) allow(w http.ResponseWriter, r *http.Request, action, resource string) (contracts.Principal, bool) {
	p := authz.PrincipalOf(r.Context())
	if err := authz.Allow(a.d.Authz, p, action, resource); err != nil {
		var ce *contracts.Error
		if !errors.As(err, &ce) {
			ce = contracts.Errf(contracts.ErrForbidden, err.Error())
		}
		WriteError(w, ce)
		return p, false
	}
	return p, true
}

// decode strictly decodes a single JSON object into dst (unknown fields are
// rejected). An empty body is allowed only when optional is true.
func decode(w http.ResponseWriter, r *http.Request, dst any, optional bool) bool {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeErrorStatus(w, http.StatusRequestEntityTooLarge, invalid("request body too large"))
		} else {
			WriteError(w, invalid("read body: "+err.Error()))
		}
		return false
	}
	if len(bytes.TrimSpace(b)) == 0 {
		if optional {
			return true
		}
		WriteError(w, invalid("request body required"))
		return false
	}
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		WriteError(w, invalid("Content-Type must be application/json"))
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		WriteError(w, invalid("invalid JSON: "+err.Error()))
		return false
	}
	if dec.More() {
		WriteError(w, invalid("invalid JSON: trailing data"))
		return false
	}
	return true
}

// pageParams parses ?cursor=&limit=.
func (a *API) pageParams(w http.ResponseWriter, r *http.Request) (ListQuery, bool) {
	q := ListQuery{Limit: a.d.Limits.DefaultPageSize}
	if s := r.URL.Query().Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > a.d.Limits.MaxPageSize {
			WriteError(w, invalidField("limit", "must be 1.."+strconv.Itoa(a.d.Limits.MaxPageSize)))
			return q, false
		}
		q.Limit = n
	}
	if c := r.URL.Query().Get("cursor"); c != "" {
		after, err := decodeCursor(c)
		if err != nil {
			WriteError(w, invalidField("cursor", "malformed"))
			return q, false
		}
		q.After = after
	}
	return q, true
}

func encodeCursor(id string) string { return base64.RawURLEncoding.EncodeToString([]byte("id:" + id)) }

func decodeCursor(c string) (string, error) {
	b, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil || !strings.HasPrefix(string(b), "id:") {
		return "", errors.New("bad cursor")
	}
	return string(b[3:]), nil
}

// page fetches limit+1 items with fetch and builds the Page envelope.
func page[T any](q ListQuery, id func(T) string, fetch func(ListQuery) ([]T, error)) (contracts.Page[T], error) {
	items, err := fetch(ListQuery{After: q.After, Limit: q.Limit + 1})
	if err != nil {
		return contracts.Page[T]{}, err
	}
	p := contracts.Page[T]{Items: items}
	if len(items) > q.Limit {
		p.Items = items[:q.Limit]
		p.NextCursor = encodeCursor(id(p.Items[q.Limit-1]))
	}
	if p.Items == nil {
		p.Items = []T{}
	}
	return p, nil
}

func parseBool(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "1", "true", "yes":
		return true, nil
	case "0", "false", "no":
		return false, nil
	}
	return false, errors.New("not a boolean")
}

func (a *API) openapi(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.allow(w, r, "openapi.read", "openapi"); !ok {
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	_, _ = w.Write(openAPIDoc)
}
