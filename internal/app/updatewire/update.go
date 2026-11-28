// Package updatewire builds the app's update service (internal/app/update) and ACME certificate
// manager (internal/app/acme) from what csd-app already has: the host agent, the backup service,
// the plugin manager, the settings store and the stack health. It owns no state of its own.
package updatewire

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/backup"
	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/app/plugin"
	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/update"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// APIPrefix is where the update REST API lives.
const APIPrefix = "/api/v1/system/updates"

// StreamingPrefixes are the bundle upload paths. Append them to api.Deps.StreamingPrefixes
// (api.DefaultStreamingPrefixes): otherwise the API chain caps bodies at 1 MiB and every bundle
// upload fails with 413. The update service applies its own 2 GiB bound.
var StreamingPrefixes = []string{APIPrefix + "/uploads", APIPrefix + "/upload", APIPrefix + "/inspect"}

// MaxBackups is how many pre-update backups are kept in <state>/updates/backups (newest first).
// At least 2, so the backup of a job still in its health gate is never pruned.
const MaxBackups = 5

// Exporter is the part of *backup.Service the pre-update backup needs.
type Exporter interface {
	Export(ctx context.Context, w io.Writer, opt backup.ExportOptions) (backup.Manifest, error)
}

// PluginManager is the part of *plugin.Manager the plugin targets need.
type PluginManager interface {
	Get(id string) (plugin.Info, error)
	Install(ctx context.Context, r io.Reader) (plugin.Info, error)
	Update(ctx context.Context, id string, r io.Reader) (plugin.Info, error)
}

// UpdateDeps are the inputs of NewUpdate. Only StateDir is required; every missing integration
// makes the corresponding feature report `unavailable` (or skip the target).
type UpdateDeps struct {
	// StateDir is the csd state dir (config.Config.StateDir, normally /var/lib/csd). The service
	// state lives in <StateDir>/updates; the agent only accepts bundles below
	// /var/lib/csd/updates/uploads.
	StateDir string

	// AgentURL + AgentHTTP build the core installer (update.AgentInstaller: stage/activate/commit/
	// rollback/state/trust and images/load, each verified by the agent itself) and the OS package
	// client. AgentURL "" or "none" = no agent (core/OS updates unavailable). Agent overrides the
	// OS package client only (tests).
	Agent     AgentCaller
	AgentURL  string       // config.App.AgentURL, e.g. https://127.0.0.1:7443
	AgentHTTP *http.Client // mTLS client with the app identity (TLS config from internalTLS)

	// OSPackages enables apt listing/upgrade through the agent (native install). Default on when
	// an agent is configured; set DisableOSPackages for profiles without apt.
	DisableOSPackages bool

	Backup  Exporter      // *backup.Service: config archive without secrets (mandatory for apply)
	Plugins PluginManager // *plugin.Manager (nil = plugin targets unsupported)

	// VendorDir + ReloadVendors enable vendor-profile targets. Leave empty until the vendor store
	// reads VendorDir/current (see update/AGENT_API.md); empty = vendor targets are skipped.
	VendorDir     string
	ReloadVendors func() error

	Health   update.HealthFunc // stack health for the post-activation gate (nil = always healthy)
	Events   events.Publisher  // optional
	Channel  *update.ChannelConfig
	Version  func() string // running version (default obs.Version)
	TrustDir string        // default bundle.DefaultTrustDir
	Logger   *slog.Logger
}

// NewUpdate builds the update service and its REST routes (update.Register plus the aliases the
// ops UI calls, see Routes). The caller must run svc.Start(ctx) once the app runs.
func NewUpdate(d UpdateDeps) (*update.Service, restx.Routes, error) {
	if d.StateDir == "" {
		return nil, nil, errors.New("updatewire: StateDir required")
	}
	stateDir := filepath.Join(d.StateDir, "updates")
	cfg := update.Config{StateDir: stateDir, TrustDir: d.TrustDir, Version: d.Version, Health: d.Health,
		Events: d.Events, Channel: d.Channel, Logger: d.Logger}
	agent, err := d.agent()
	if err != nil {
		return nil, nil, err
	}
	if hasAgentURL(d.AgentURL) {
		hc := d.AgentHTTP
		if hc == nil { // insecure dev only
			hc = &http.Client{}
		}
		inst, err := update.NewAgentInstaller(d.AgentURL, hc)
		if err != nil {
			return nil, nil, err
		}
		// Images load straight from the uploaded bundle; on a host without a container runtime
		// (agent 501) the service stages the archive for a manual load instead.
		cfg.Installer, cfg.Images = inst, inst
	}
	if agent != nil && !d.DisableOSPackages {
		cfg.OS = AgentPackages{Agent: agent}
	}
	if d.Backup != nil {
		cfg.Backup = PruneBackups(update.ExportBackup(filepath.Join(stateDir, "backups"), "zip", ConfigExport(d.Backup)), MaxBackups)
	}
	if d.Plugins != nil {
		cfg.Plugins = PluginAdapter{M: d.Plugins}
	}
	if d.VendorDir != "" {
		cfg.VendorDir = d.VendorDir
		cfg.Reload = d.ReloadVendors
	}
	svc, err := update.New(cfg)
	if err != nil {
		return nil, nil, err
	}
	return svc, Routes(svc), nil
}

func (d UpdateDeps) agent() (AgentCaller, error) {
	if d.Agent != nil {
		return d.Agent, nil
	}
	if !hasAgentURL(d.AgentURL) {
		return nil, nil
	}
	return NewHTTPAgent(d.AgentURL, d.AgentHTTP)
}

func hasAgentURL(u string) bool { return u != "" && u != "none" }

// ConfigExport streams a configuration backup (all registered sections, never secrets).
func ConfigExport(e Exporter) func(ctx context.Context, w io.Writer) error {
	return func(ctx context.Context, w io.Writer) error {
		_, err := e.Export(ctx, w, backup.ExportOptions{IncludeSecrets: false,
			Principal: contracts.Principal{Name: "update", Source: contracts.SourceSystem}})
		return err
	}
}

// PruneBackups wraps bc: after each successful backup, all but the newest keep (min 2) regular
// files in the backup's directory are removed, so pre-update backups do not grow without bound.
func PruneBackups(bc update.BackupCreator, keep int) update.BackupCreator {
	keep = max(keep, 2)
	return update.BackupFunc(func(ctx context.Context, label string) (string, error) {
		ref, err := bc.CreatePreUpdate(ctx, label)
		if err != nil {
			return ref, err
		}
		pruneDir(filepath.Dir(ref), filepath.Base(ref), keep)
		return ref, nil
	})
}

// pruneDir removes the oldest regular files (by mtime, never except) beyond keep. Temp files
// (".backup-*") are left alone.
func pruneDir(dir, except string, keep int) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type f struct {
		name string
		mod  time.Time
	}
	var fs []f
	for _, e := range ents {
		if !e.Type().IsRegular() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		fs = append(fs, f{e.Name(), info.ModTime()})
	}
	sort.Slice(fs, func(i, j int) bool {
		if fs[i].name == except || fs[j].name == except {
			return fs[i].name == except
		}
		if !fs[i].mod.Equal(fs[j].mod) {
			return fs[i].mod.After(fs[j].mod)
		}
		return fs[i].name > fs[j].name
	})
	for _, x := range fs[min(keep, len(fs)):] {
		_ = os.Remove(filepath.Join(dir, x.name))
	}
}

// PluginAdapter implements update.PluginInstaller: Install for new ids, Update otherwise.
type PluginAdapter struct{ M PluginManager }

// InstallPackage implements update.PluginInstaller.
func (p PluginAdapter) InstallPackage(ctx context.Context, id string, r io.Reader) (string, error) {
	_, err := p.M.Get(id)
	var info plugin.Info
	switch {
	case err == nil:
		info, err = p.M.Update(ctx, id, r)
	case isNotFound(err):
		info, err = p.M.Install(ctx, r)
		if err == nil && info.ID != id {
			return "", &contracts.Error{Code: contracts.ErrInvalid,
				Message: "plugin package id " + info.ID + " does not match bundle target " + id}
		}
	}
	if err != nil {
		return "", err
	}
	switch {
	case info.PendingUpdate != nil:
		return "awaiting capability approval", nil
	case !info.Approved:
		return "installed; awaiting approval", nil
	case !info.Enabled:
		return "installed (disabled)", nil
	}
	return "", nil
}

func isNotFound(err error) bool {
	var ce *contracts.Error
	return errors.As(err, &ce) && ce.Code == contracts.ErrNotFound
}

// Routes returns the update REST routes: update.Register (API.md) plus aliases for the ops UI
// (web/src/features/ops/api.ts), which addresses uploads by bundle id directly below the prefix:
//
//	POST   /api/v1/system/updates/upload        multipart "file" → 201 Upload + "bundle_id"
//	POST   /api/v1/system/updates/{id}/inspect  → Upload + "bundle_id", "signature", "current_version"
//	POST   /api/v1/system/updates/{id}/apply    {"confirm":true} → 202 Job
//	DELETE /api/v1/system/updates/{id}          → 204
func Routes(svc *update.Service) restx.Routes {
	a := aliases{svc: svc}
	return restx.RoutesFunc(func(mux *http.ServeMux) {
		svc.Register(mux)
		mux.HandleFunc("POST "+APIPrefix+"/upload", a.upload)
		mux.HandleFunc("POST "+APIPrefix+"/{id}/inspect", a.inspect)
		mux.HandleFunc("POST "+APIPrefix+"/{id}/apply", a.apply)
		mux.HandleFunc("DELETE "+APIPrefix+"/{id}", a.discard)
	})
}

type aliases struct{ svc *update.Service }

// maxUploadAlias bounds the alias upload body (matches update.DefaultMaxUploadBytes + multipart slack).
const maxUploadAlias = update.DefaultMaxUploadBytes + 1<<20

func (a aliases) upload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadAlias)
	var body io.Reader = r.Body
	size := r.ContentLength
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct == "multipart/form-data" {
		mr, err := r.MultipartReader()
		if err != nil {
			writeErr(w, &contracts.Error{Code: contracts.ErrInvalid, Message: "multipart: " + err.Error()})
			return
		}
		body = nil
		for range 16 { // bounded: skip at most a few non-file parts
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			if part.FormName() == "file" {
				body, size = part, -1
				break
			}
			part.Close()
		}
		if body == nil {
			writeErr(w, &contracts.Error{Code: contracts.ErrInvalid, Message: "multipart upload needs a \"file\" part"})
			return
		}
	}
	u, err := a.svc.Upload(r.Context(), body, size, "upload", true)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, withFields(u, map[string]any{"bundle_id": u.ID}))
}

func (a aliases) inspect(w http.ResponseWriter, r *http.Request) {
	u, err := a.svc.GetUpload(r.PathValue("id"))
	if err != nil {
		writeErr(w, err)
		return
	}
	// Stored uploads were fully verified (signature, manifest, digests) when they were accepted
	// and are re-verified before apply.
	writeJSON(w, http.StatusOK, withFields(u, map[string]any{"bundle_id": u.ID,
		"signature":       map[string]any{"status": "trusted", "key_id": u.KeyID},
		"current_version": a.svc.Status(r.Context()).Version}))
}

func (a aliases) apply(w http.ResponseWriter, r *http.Request) {
	var opt update.ApplyOptions
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&opt); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, &contracts.Error{Code: contracts.ErrInvalid, Message: "invalid JSON body: " + err.Error()})
		return
	}
	j, err := a.svc.Apply(r.Context(), r.PathValue("id"), opt)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, j)
}

func (a aliases) discard(w http.ResponseWriter, r *http.Request) {
	if err := a.svc.DeleteUpload(r.PathValue("id")); err != nil {
		writeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// withFields returns v's JSON object with extra keys added (extra wins).
func withFields(v any, extra map[string]any) map[string]any {
	out := map[string]any{}
	if b, err := json.Marshal(v); err == nil {
		_ = json.Unmarshal(b, &out)
	}
	for k, x := range extra {
		out[k] = x
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeErr mirrors the update package's error mapping (413 for oversized uploads).
func writeErr(w http.ResponseWriter, err error) {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": &contracts.Error{
			Code: contracts.ErrResourceLimit, Message: "upload too large"}})
		return
	}
	ce := restx.AsError(err)
	st := restx.StatusFor(ce.Code)
	if ce.Code == contracts.ErrResourceLimit {
		st = http.StatusRequestEntityTooLarge
	}
	writeJSON(w, st, map[string]any{"error": ce})
}
