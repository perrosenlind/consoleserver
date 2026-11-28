// Package adminapi serves the csd-app administrative REST surface: the
// write-only secrets vault (§71, docs/06-rest-api.md §5.14), config-only
// backup/restore (§70) and diagnostics bundles (§72, §5.13). It also holds
// the adapters that hand vault plaintext to trusted subsystems (workflow,
// notify, transfer, plugin) through a *secrets.Consumer.
//
// Security invariants:
//   - No route returns a secret value. Handlers see only secrets.Manager,
//     which has no plaintext method; ExportSealed is not reachable from here.
//   - Backups made or restored through REST never contain secrets. Archives
//     with a sealed secrets file are refused for download and restore.
//   - Every route refuses Principal.Source == MCP with 403 (ADR-024).
package adminapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api/authz"
	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/app/diag"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/secrets"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DefaultMaxUpload bounds an uploaded restore archive.
const DefaultMaxUpload = 64 << 20

// DefaultBundlePrefix is the files-root relative directory of bundles.
const DefaultBundlePrefix = "bundles"

// VaultStatus is optionally implemented by the secrets manager
// (*secrets.Vault does) to report whether master.key is passphrase-protected.
type VaultStatus interface {
	Protected() bool
}

// VaultRotator is optionally implemented by the secrets manager
// (*secrets.Vault does) to rotate the data key.
type VaultRotator interface {
	RotateDataKey(ctx context.Context, p contracts.Principal) error
}

// RefChecker reports which configuration objects reference a secret
// (e.g. "connection_profile:01H..."). DELETE refuses a referenced secret
// unless ?force=true.
type RefChecker interface {
	SecretRefs(ctx context.Context, id string) ([]string, error)
}

// Deps wires the handler. Each sub-surface is optional: a nil dependency
// makes its routes answer 503 unavailable with details.component.
type Deps struct {
	// Secrets is the write-only management surface (pass the *secrets.Vault).
	// It may also implement VaultStatus and VaultRotator.
	Secrets secrets.Manager
	// SecretRefs optionally blocks deleting referenced secrets.
	SecretRefs RefChecker

	// Backup is the config backup service. REST never includes secrets.
	Backup *backup.Service
	// BackupRegistry optionally lists sections, used for include_bookmarks.
	BackupRegistry *backup.Registry
	// BackupDir holds REST-created archives (e.g. <state>/backups).
	BackupDir string
	// MaxUpload bounds an uploaded restore archive (default DefaultMaxUpload).
	MaxUpload int64

	// Diag builds diagnostics bundles (pass the *diag.Builder).
	Diag *diag.Builder
	// BundleDir is where bundles are written (files root "bundles/").
	BundleDir string
	// BundlePrefix is the files-root relative path reported as file_path
	// (default DefaultBundlePrefix).
	BundlePrefix string

	Authz  authz.Authorizer
	Logger *slog.Logger
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Handler serves the admin REST routes.
type Handler struct {
	d       Deps
	log     *slog.Logger
	now     func() time.Time
	backSem chan struct{} // one backup/restore at a time
	diagSem chan struct{} // one bundle build at a time
}

// New validates d and returns a Handler. Directories for configured
// surfaces are created (0700 backups, 0750 bundles).
func New(d Deps) (*Handler, error) {
	if v, ok := d.Secrets.(*secrets.Vault); ok && v == nil {
		d.Secrets = nil
	}
	h := &Handler{d: d, log: d.Logger, now: d.Now,
		backSem: make(chan struct{}, 1), diagSem: make(chan struct{}, 1)}
	if h.log == nil {
		h.log = slog.Default()
	}
	if h.now == nil {
		h.now = time.Now
	}
	if h.d.MaxUpload <= 0 {
		h.d.MaxUpload = DefaultMaxUpload
	}
	if h.d.BundlePrefix == "" {
		h.d.BundlePrefix = DefaultBundlePrefix
	}
	if d.Backup != nil {
		if d.BackupDir == "" {
			return nil, errors.New("adminapi: BackupDir required with Backup")
		}
		if err := os.MkdirAll(d.BackupDir, 0o700); err != nil {
			return nil, fmt.Errorf("adminapi: backup dir: %w", err)
		}
	}
	if d.Diag != nil {
		if d.BundleDir == "" {
			return nil, errors.New("adminapi: BundleDir required with Diag")
		}
		if err := os.MkdirAll(d.BundleDir, 0o750); err != nil {
			return nil, fmt.Errorf("adminapi: bundle dir: %w", err)
		}
	}
	return h, nil
}

// Register mounts every route on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/secrets", h.listSecrets)
	mux.HandleFunc("POST /api/v1/secrets", h.createSecret)
	mux.HandleFunc("GET /api/v1/secrets/vault", h.vaultStatus)
	mux.HandleFunc("POST /api/v1/secrets/vault/rotate", h.vaultRotate)
	mux.HandleFunc("POST /api/v1/secrets/vault/seal", h.vaultSeal)
	mux.HandleFunc("POST /api/v1/secrets/vault/unseal", h.vaultSeal)
	mux.HandleFunc("GET /api/v1/secrets/{id}", h.getSecret)
	mux.HandleFunc("PUT /api/v1/secrets/{id}", h.replaceSecret)
	mux.HandleFunc("DELETE /api/v1/secrets/{id}", h.deleteSecret)

	mux.HandleFunc("GET /api/v1/backups", h.listBackups)
	mux.HandleFunc("POST /api/v1/backups", h.createBackup)
	mux.HandleFunc("POST /api/v1/backups/restore", h.restoreBackup)
	mux.HandleFunc("GET /api/v1/backups/{id}/download", h.downloadBackup)
	mux.HandleFunc("DELETE /api/v1/backups/{id}", h.deleteBackup)

	mux.HandleFunc("GET /api/v1/diagnostics-bundles", h.listBundles)
	mux.HandleFunc("POST /api/v1/diagnostics-bundles", h.createBundle)
	mux.HandleFunc("GET /api/v1/diagnostics-bundles/{name}/download", h.downloadBundle)
}

// guard refuses MCP callers (ADR-024) and runs authz. It must run before
// the body is read.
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

// acquire takes sem or writes 429 resource_limit when sem is held.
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

// boolQuery parses an optional boolean query parameter.
func boolQuery(r *http.Request, name string) (bool, error) {
	switch r.URL.Query().Get(name) {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	}
	return false, restx.InvalidField(name, "must be true or false")
}

// checkQuery rejects unknown query parameters (docs/06-rest-api.md §2.5).
func checkQuery(r *http.Request, allowed ...string) error {
	for k := range r.URL.Query() {
		ok := false
		for _, a := range allowed {
			if k == a {
				ok = true
				break
			}
		}
		if !ok {
			return restx.InvalidField(k, "unknown query parameter")
		}
	}
	return nil
}

// dryRunHeader reports X-CSD-Dry-Run: 1.
func dryRunHeader(r *http.Request) bool {
	v := r.Header.Get("X-CSD-Dry-Run")
	return v == "1" || v == "true"
}
