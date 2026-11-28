// Package settingsapi serves the csd-app settings REST endpoints used by the
// web settings UI (docs/06-rest-api.md §5.1, §5.4): public listeners with
// confirm-or-auto-revert (ADR-026), TLS certificate upload (private key to
// the vault, ADR-011), ACME and general settings, per-adapter serial-over-IP
// and SSH/Telnet connection profiles holding secret references only.
//
// There are deliberately no MCP tools here: MCP cannot change policy or
// listeners (ADR-024).
package settingsapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/db"
)

// Settings keys owned by this package.
const (
	KeyListeners  = "app.listeners"
	KeyACME       = "app.acme"
	KeyGeneral    = "app.general"
	KeyTLSUpload  = "app.tls.uploaded"
	soipKeyPrefix = "adapters."
	soipKeySuffix = ".serial_over_ip"
)

// DefaultRevertAfter is the default listener auto-revert timeout.
const DefaultRevertAfter = 60 * time.Second

// SoIPKey returns the Settings key holding adapter id's serial-over-IP
// configuration ("adapters.<id>.serial_over_ip"); the broker reads it.
func SoIPKey(adapterID string) string { return soipKeyPrefix + adapterID + soipKeySuffix }

// ListenerApplier applies a listener set to the running server. It is
// called synchronously from the PUT request (and from the auto-revert
// timer), so it must bind the new listeners and close the old ones WITHOUT
// draining in-flight requests (no http.Server.Shutdown on the listener that
// carried the calling request), or it deadlocks waiting for its caller.
type ListenerApplier interface {
	ApplyListeners(ctx context.Context, ls []Listener) error
}

// SecretStore stores a secret value in the vault and returns its id.
type SecretStore interface {
	PutSecret(ctx context.Context, name, kind string, value []byte) (id string, err error)
}

// AdapterGetter looks up an adapter; a missing one returns a not_found
// *contracts.Error (db.IsNotFound).
type AdapterGetter interface {
	GetAdapter(ctx context.Context, id string) (contracts.Adapter, error)
}

// SerialOverIPReloader tells the broker to re-read serial-over-IP config.
type SerialOverIPReloader interface {
	ReloadSerialOverIP(ctx context.Context) error
}

// Timer is a stoppable pending callback (time.Timer satisfies it).
type Timer interface{ Stop() bool }

// Deps are the handler's collaborators. DB is required; everything else is
// optional.
type Deps struct {
	DB           *db.DB
	Authz        authz.Authorizer
	Listeners    ListenerApplier      // nil: persist only, restart_required
	Secrets      SecretStore          // nil: TLS upload answers 503 component=vault
	Adapters     AdapterGetter        // nil: DB.Adapters()
	SoIPReloader SerialOverIPReloader // nil: broker_reload "not_supported"
	TLSDir       string               // uploaded certificates are written here ("" → 503)
	RevertAfter  time.Duration        // default DefaultRevertAfter
	// InitialListeners is returned by GET /settings/listeners until a set
	// has been persisted (normally the csd.yaml listeners).
	InitialListeners []Listener
	DefaultTimezone  string // default general.timezone ("" → UTC)
	Now              func() time.Time
	AfterFunc        func(d time.Duration, f func()) Timer
	Logger           *slog.Logger
}

// Handler serves the settings routes.
type Handler struct {
	d   Deps
	log *slog.Logger

	lmu     sync.Mutex // serialises listener changes and guards pending
	pending *pendingChange

	pmu  sync.Mutex // serialises profile writes (name uniqueness)
	smu  sync.Mutex // serialises serial-over-IP writes (port uniqueness)
	tmu  sync.Mutex // serialises TLS uploads
	repo map[string]*db.DocRepo
}

// New builds a Handler.
func New(d Deps) (*Handler, error) {
	if d.DB == nil {
		return nil, errors.New("settingsapi: DB is required")
	}
	if d.RevertAfter <= 0 {
		d.RevertAfter = DefaultRevertAfter
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.AfterFunc == nil {
		d.AfterFunc = func(dur time.Duration, f func()) Timer { return time.AfterFunc(dur, f) }
	}
	if d.Adapters == nil {
		d.Adapters = dbAdapters{d.DB.Adapters()}
	}
	if d.DefaultTimezone == "" {
		d.DefaultTimezone = "UTC"
	}
	lg := d.Logger
	if lg == nil {
		lg = slog.Default()
	}
	h := &Handler{d: d, log: lg.With("component", "settingsapi"), repo: map[string]*db.DocRepo{}}
	for _, k := range []profileKind{kindSSH, kindTelnet} {
		r, err := d.DB.Docs(k.table)
		if err != nil {
			return nil, err
		}
		h.repo[k.name] = r
	}
	return h, nil
}

type dbAdapters struct{ r *db.AdapterRepo }

func (a dbAdapters) GetAdapter(ctx context.Context, id string) (contracts.Adapter, error) {
	return a.r.Get(ctx, id)
}

// Register mounts every route on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/settings/listeners", h.getListeners)
	mux.HandleFunc("PUT /api/v1/settings/listeners", h.putListeners)
	mux.HandleFunc("GET /api/v1/settings/listeners/pending", h.getPending)
	mux.HandleFunc("POST /api/v1/settings/listeners/confirm", h.confirmListeners)
	mux.HandleFunc("POST /api/v1/settings/listeners/revert", h.revertListeners)
	mux.HandleFunc("POST /api/v1/settings/tls/upload", h.uploadTLS)
	mux.HandleFunc("GET /api/v1/settings/acme", h.getACME)
	mux.HandleFunc("PUT /api/v1/settings/acme", h.putACME)
	mux.HandleFunc("GET /api/v1/settings/general", h.getGeneral)
	mux.HandleFunc("PUT /api/v1/settings/general", h.putGeneral)
	mux.HandleFunc("GET /api/v1/adapters/{id}/serial-over-ip", h.getSoIP)
	mux.HandleFunc("PUT /api/v1/adapters/{id}/serial-over-ip", h.putSoIP)
	for _, k := range []profileKind{kindSSH, kindTelnet} {
		base := "/api/v1/profiles/" + k.name
		mux.HandleFunc("GET "+base, h.listProfiles(k))
		mux.HandleFunc("POST "+base, h.createProfile(k))
		mux.HandleFunc("GET "+base+"/{id}", h.getProfile(k))
		mux.HandleFunc("PUT "+base+"/{id}", h.putProfile(k))
		mux.HandleFunc("PATCH "+base+"/{id}", h.patchProfile(k))
		mux.HandleFunc("DELETE "+base+"/{id}", h.deleteProfile(k))
	}
}

// Close stops a pending auto-revert timer and re-persists the previous
// listener set, so a restart during the confirm window never comes up on an
// unconfirmed set (ADR-026). The running server is not re-applied. Call on
// shutdown.
func (h *Handler) Close() {
	h.lmu.Lock()
	defer h.lmu.Unlock()
	if h.pending == nil {
		return
	}
	p := h.pending
	h.pending = nil
	p.timer.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), applyTimeout)
	defer cancel()
	if err := h.d.DB.Settings().Set(ctx, KeyListeners, p.Previous); err != nil {
		h.log.Error("restoring previous listeners on shutdown failed", "change_id", p.ID, "err", err)
		return
	}
	h.log.Warn("unconfirmed listener change discarded on shutdown", "change_id", p.ID)
}

func (h *Handler) allow(w http.ResponseWriter, r *http.Request, action, resource string) bool {
	_, ok := restx.Allow(h.d.Authz, w, r, action, resource)
	return ok
}

// getSetting decodes key into out; a missing key leaves out untouched and
// returns false.
func (h *Handler) getSetting(ctx context.Context, key string, out any) (bool, error) {
	err := h.d.DB.Settings().Get(ctx, key, out)
	if db.IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

func unavailable(w http.ResponseWriter, component, reason string) {
	restx.WriteError(w, &contracts.Error{Code: contracts.ErrUnavailable, Message: component + " unavailable",
		Details: map[string]any{"component": component, "reason": reason}})
}
