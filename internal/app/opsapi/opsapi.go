// Package opsapi serves the Operations web UI routes that have no other
// owner (web/src/features/ops/api.ts):
//
//	GET  /api/v1/backup/sections                      -> Page<{name, description?}>
//	POST /api/v1/backup/export     {sections}         -> application/zip download (never secrets)
//	POST /api/v1/backup/import?mode=&dry_run=&sections=&skip_secrets=1 (multipart "file") -> backup.ImportReport
//	GET  /api/v1/backup/last-restore                  -> backup.RestoreResult (404 when none)
//	GET  /api/v1/diagnostics/sources                  -> {pcaps:[{id,name,size}], logs:[], event_categories:[]}
//	POST /api/v1/diagnostics/bundles  diag.Request    -> 201 {id, size, filename, manifest}
//	GET  /api/v1/diagnostics/bundles/{id}/download    -> application/zip
//	GET  /api/v1/system/services                      -> Page<ServiceState>
//	POST /api/v1/system/services/{name}/restart {confirm:true} -> 202
//	POST /api/v1/system/reboot   {reason, confirm:true} -> 202
//	POST /api/v1/system/shutdown {reason, confirm:true} -> 202
//
// Security invariants: backups through these routes never contain secrets
// (export forces IncludeSecrets=false, import forces SkipSecrets and refuses
// archives that carry secrets with 403); diagnostics redaction cannot be
// disabled; every mutating route and every download refuses MCP principals
// (ADR-024). Every handler runs the authorizer.
package opsapi

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/agentclient"
	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/app/diag"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Defaults for the bounds in Deps.
const (
	DefaultMaxUpload = 64 << 20  // uploaded import archive
	DefaultMaxExport = 256 << 20 // exported archive
	// MaxPcaps bounds the pcap list in diagnostics sources.
	MaxPcaps = 1000
	// MaxLogs bounds the component log names in diagnostics sources.
	MaxLogs = 256
)

// PcapInfo is one selectable capture for a diagnostics bundle. ID is what
// goes into diag.Request.PCAPs.
type PcapInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// PcapLister lists stored captures (e.g. files under the files-root pcap/).
type PcapLister interface {
	ListPcaps(ctx context.Context) ([]PcapInfo, error)
}

// PcapListerFunc adapts a function to PcapLister.
type PcapListerFunc func(ctx context.Context) ([]PcapInfo, error)

// ListPcaps implements PcapLister.
func (f PcapListerFunc) ListPcaps(ctx context.Context) ([]PcapInfo, error) { return f(ctx) }

// LogLister names the component logs a bundle may include (a
// diag.LogProvider satisfies it).
type LogLister interface {
	AvailableLogs() []string
}

// SystemClient is the host agent system API. *agentclient.Client satisfies it.
type SystemClient interface {
	SystemServices(ctx context.Context) ([]agentclient.ServiceState, error)
	RestartService(ctx context.Context, name string) error
	Reboot(ctx context.Context, reason string) error
	Shutdown(ctx context.Context, reason string) error
}

// Deps wires the handler. Every sub-surface is optional: a nil dependency
// makes its routes answer 503 unavailable with details.component.
type Deps struct {
	// Backup exports/imports configuration archives (never with secrets).
	Backup *backup.Service
	// BackupRegistry lists the sections (GET backup/sections).
	BackupRegistry *backup.Registry
	// SectionDescriptions optionally describes sections by name.
	SectionDescriptions map[string]string
	// RestoreDir is <state>/app/restore, where csd-app records the result of importing an
	// archive staged by csd-recovery (GET backup/last-restore; "" = 503).
	RestoreDir string
	// TempDir holds export/import temp files (default os.TempDir()).
	TempDir string
	// MaxUpload bounds an uploaded import archive (default DefaultMaxUpload).
	MaxUpload int64
	// MaxExport bounds an exported archive (default DefaultMaxExport).
	MaxExport int64

	// Diag builds diagnostics bundles; BundleDir (required with Diag) holds them.
	Diag      *diag.Builder
	BundleDir string
	// Pcaps and Logs feed GET diagnostics/sources (both optional).
	Pcaps PcapLister
	Logs  LogLister

	// System proxies to the host agent system API.
	System SystemClient

	Authz  authz.Authorizer
	Logger *slog.Logger
	Now    func() time.Time
}

// Handler serves the routes.
type Handler struct {
	d       Deps
	log     *slog.Logger
	now     func() time.Time
	backSem chan struct{} // one export/import at a time
	diagSem chan struct{} // one bundle build at a time
}

// New validates d and returns a Handler. BundleDir is created (0750) when
// Diag is set.
func New(d Deps) (*Handler, error) {
	h := &Handler{d: d, log: d.Logger, now: d.Now, backSem: make(chan struct{}, 1), diagSem: make(chan struct{}, 1)}
	if h.log == nil {
		h.log = slog.Default()
	}
	if h.now == nil {
		h.now = contracts.Now
	}
	if h.d.MaxUpload <= 0 {
		h.d.MaxUpload = DefaultMaxUpload
	}
	if h.d.MaxExport <= 0 {
		h.d.MaxExport = DefaultMaxExport
	}
	if h.d.TempDir == "" {
		h.d.TempDir = os.TempDir()
	}
	if d.Diag != nil {
		if d.BundleDir == "" {
			return nil, errors.New("opsapi: BundleDir required with Diag")
		}
		if err := os.MkdirAll(d.BundleDir, 0o750); err != nil {
			return nil, fmt.Errorf("opsapi: bundle dir: %w", err)
		}
	}
	return h, nil
}

// Register mounts every route on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/backup/sections", h.backupSections)
	mux.HandleFunc("POST /api/v1/backup/export", h.backupExport)
	mux.HandleFunc("POST /api/v1/backup/import", h.backupImport)
	mux.HandleFunc("GET /api/v1/backup/last-restore", h.lastRestore)

	mux.HandleFunc("GET /api/v1/diagnostics/sources", h.diagSources)
	mux.HandleFunc("POST /api/v1/diagnostics/bundles", h.diagCreate)
	mux.HandleFunc("GET /api/v1/diagnostics/bundles/{id}/download", h.diagDownload)

	mux.HandleFunc("GET /api/v1/system/services", h.services)
	mux.HandleFunc("POST /api/v1/system/services/{name}/restart", h.restartService)
	mux.HandleFunc("POST /api/v1/system/reboot", h.power("reboot"))
	mux.HandleFunc("POST /api/v1/system/shutdown", h.power("shutdown"))
}

// guard refuses MCP callers (ADR-024) and runs authz; use it on mutating
// routes and downloads, before the body is read.
func (h *Handler) guard(w http.ResponseWriter, r *http.Request, action, resource string) (contracts.Principal, bool) {
	if restx.Principal(r).Source == contracts.SourceMCP {
		restx.WriteError(w, &contracts.Error{Code: contracts.ErrForbidden,
			Message: "not available to MCP clients", Details: map[string]any{"reason": "mcp_forbidden"}})
		return contracts.Principal{}, false
	}
	return restx.Allow(h.d.Authz, w, r, action, resource)
}

// unavailable writes 503 for a missing component.
func unavailable(w http.ResponseWriter, component, reason string) {
	restx.WriteError(w, &contracts.Error{Code: contracts.ErrUnavailable,
		Message: component + " unavailable", Details: map[string]any{"component": component, "reason": reason}})
}

// acquire takes sem or writes 429 resource_limit when it is held.
func acquire(w http.ResponseWriter, sem chan struct{}) bool {
	select {
	case sem <- struct{}{}:
		return true
	default:
		w.Header().Set("Retry-After", "5")
		restx.WriteError(w, &contracts.Error{Code: contracts.ErrResourceLimit, Message: "another operation is running",
			Details: map[string]any{"limit": 1, "current": 1, "retry_after": 5}})
		return false
	}
}

// stamp returns "<prefix>-YYYYMMDDTHHMMSSZ-<8 hex>".
func stamp(prefix string, t time.Time) string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + t.UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b[:])
}

// boolParam parses an optional boolean query value ("1|0|true|false").
func boolParam(r *http.Request, name string, def bool) (bool, error) {
	switch r.URL.Query().Get(name) {
	case "":
		return def, nil
	case "1", "true":
		return true, nil
	case "0", "false":
		return false, nil
	}
	return false, restx.InvalidField(name, "must be 1, 0, true or false")
}
