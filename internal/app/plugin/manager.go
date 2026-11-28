package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Status of an installed plugin.
type Status string

const (
	StatusPendingApproval       Status = "pending_approval"        // grants not yet approved
	StatusDisabled              Status = "disabled"                // approved, not running
	StatusEnabled               Status = "enabled"                 // loaded and serving
	StatusError                 Status = "error"                   // enabled but failed to load
	StatusUpdatePendingApproval Status = "update_pending_approval" // running old version; new one needs approval
)

// Config configures the Manager.
type Config struct {
	// Dir is the plugin state root (default <state>/plugins).
	Dir string
	// Trust holds the keys trusted to sign plugins (nil = none).
	Trust *TrustStore
	// AllowUnsigned permits installing unsigned (or untrusted-key) plugins;
	// they are flagged in Info.Signature.Warning.
	AllowUnsigned bool
	// Git clones repositories for install-from-git (default ExecGit{}).
	Git GitRunner
	// Limits bounds uploaded archives and checkouts.
	Limits ArchiveLimits
	// Engine is the runtime configuration; CacheDir defaults to Dir/.cache.
	Engine EngineConfig
	// Services are the host services exposed to plugins.
	Services HostServices
	// Clock (tests).
	Now func() time.Time
}

// pluginState is persisted as <Dir>/<id>/state.json (atomic rename = swap).
type pluginState struct {
	ID          string                     `json:"id"`
	Current     string                     `json:"current"`            // version dir name
	Previous    string                     `json:"previous,omitempty"` // rollback target
	Pending     string                     `json:"pending,omitempty"`  // update awaiting approval
	Enabled     bool                       `json:"enabled"`
	Granted     *Capabilities              `json:"granted,omitempty"` // approved capabilities
	Signatures  map[string]SignatureStatus `json:"signatures"`        // per version dir
	Sources     map[string]string          `json:"sources"`           // per version dir
	InstalledAt time.Time                  `json:"installed_at"`
	UpdatedAt   time.Time                  `json:"updated_at"`
}

type record struct {
	st       pluginState
	manifest *Manifest // of Current
	pending  *Manifest // of Pending
	loaded   *Loaded
	err      string
}

// Manager installs, updates and runs plugins.
type Manager struct {
	cfg    Config
	engine *Engine
	log    *slog.Logger

	mu      sync.Mutex // guards plugins map and record fields
	opMu    sync.Mutex // serialises lifecycle operations
	plugins map[string]*record
}

// NewManager creates the manager and its engine. Call Start to load
// persisted plugins and Close on shutdown.
func NewManager(cfg Config) (*Manager, error) {
	if cfg.Dir == "" {
		return nil, errors.New("plugin: Config.Dir is required")
	}
	if cfg.Git == nil {
		cfg.Git = ExecGit{}
	}
	if cfg.Now == nil {
		cfg.Now = contracts.Now
	}
	if cfg.Engine.CacheDir == "" {
		cfg.Engine.CacheDir = filepath.Join(cfg.Dir, ".cache")
	}
	for _, d := range []string{cfg.Dir, filepath.Join(cfg.Dir, ".staging")} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, err
		}
	}
	e, err := NewEngine(cfg.Engine, cfg.Services)
	if err != nil {
		return nil, err
	}
	log := cfg.Services.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Manager{cfg: cfg, engine: e, log: log.With("component", "plugins"), plugins: map[string]*record{}}, nil
}

// Engine returns the runtime engine.
func (m *Manager) Engine() *Engine { return m.engine }

// Start loads persisted state and enables plugins that were enabled.
// Failures are recorded per plugin (status "error"), not returned.
func (m *Manager) Start(ctx context.Context) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	ents, err := os.ReadDir(m.cfg.Dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		if !e.IsDir() || !reID.MatchString(e.Name()) {
			continue
		}
		rec, err := m.readRecord(e.Name())
		if err != nil {
			m.log.Error("plugin state unreadable", "plugin", e.Name(), "err", err)
			continue
		}
		m.mu.Lock()
		m.plugins[rec.st.ID] = rec
		m.mu.Unlock()
		if rec.st.Enabled {
			if err := m.load(ctx, rec); err != nil {
				m.log.Error("plugin failed to load", "plugin", rec.st.ID, "err", err)
			}
		}
	}
	return nil
}

// Close unloads all plugins.
func (m *Manager) Close(ctx context.Context) error { return m.engine.Close(ctx) }

func (m *Manager) pluginDir(id string) string { return filepath.Join(m.cfg.Dir, id) }
func (m *Manager) versionDir(id, v string) string {
	return filepath.Join(m.cfg.Dir, id, "versions", v)
}

func (m *Manager) readRecord(id string) (*record, error) {
	b, err := readFileLimited(filepath.Join(m.pluginDir(id), "state.json"), 1<<20)
	if err != nil {
		return nil, err
	}
	rec := &record{}
	if err := json.Unmarshal(b, &rec.st); err != nil {
		return nil, err
	}
	if rec.st.ID != id {
		return nil, fmt.Errorf("state id %q does not match directory", rec.st.ID)
	}
	if rec.manifest, err = readManifest(m.versionDir(id, rec.st.Current)); err != nil {
		return nil, err
	}
	if rec.st.Pending != "" {
		if rec.pending, err = readManifest(m.versionDir(id, rec.st.Pending)); err != nil {
			m.log.Warn("dropping unreadable pending update", "plugin", id, "err", err)
			rec.st.Pending = ""
		}
	}
	return rec, nil
}

func readManifest(dir string) (*Manifest, error) {
	b, err := readFileLimited(filepath.Join(dir, ManifestFile), 64<<10)
	if err != nil {
		return nil, err
	}
	return ParseManifest(b)
}

func (m *Manager) saveState(st *pluginState) error {
	st.UpdatedAt = m.cfg.Now()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(m.pluginDir(st.ID), "state.json"), b, 0o640)
}

// ---- staging -------------------------------------------------------------------

type staged struct {
	dir      string
	manifest *Manifest
	sig      SignatureStatus
}

func (s *staged) cleanup() {
	if s != nil && s.dir != "" {
		_ = os.RemoveAll(s.dir)
	}
}

func (m *Manager) newStagingDir() (string, error) {
	return os.MkdirTemp(filepath.Join(m.cfg.Dir, ".staging"), "pkg-")
}

// stageArchive extracts and verifies an uploaded archive.
func (m *Manager) stageArchive(ctx context.Context, r io.Reader) (*staged, error) {
	dir, err := m.newStagingDir()
	if err != nil {
		return nil, err
	}
	s := &staged{dir: dir}
	if err := extractArchive(r, filepath.Join(m.cfg.Dir, ".staging"), dir, m.cfg.Limits); err != nil {
		s.cleanup()
		return nil, err
	}
	if err := m.verifyStaged(ctx, s); err != nil {
		s.cleanup()
		return nil, err
	}
	return s, nil
}

// stageGit clones and verifies a repository.
func (m *Manager) stageGit(ctx context.Context, repoURL, ref string) (*staged, error) {
	allowFile := false
	if g, ok := m.cfg.Git.(ExecGit); ok {
		allowFile = g.AllowFile
	}
	if err := ValidateGitSource(repoURL, ref, allowFile); err != nil {
		return nil, &contracts.Error{Code: contracts.ErrInvalid, Message: err.Error()}
	}
	parent, err := m.newStagingDir()
	if err != nil {
		return nil, err
	}
	// The checkout lives in parent/pkg; callers remove parent.
	dir := filepath.Join(parent, "pkg")
	cleanup := func() { _ = os.RemoveAll(parent) }
	if err := m.cfg.Git.Clone(ctx, repoURL, ref, dir); err != nil {
		cleanup()
		return nil, &contracts.Error{Code: contracts.ErrUnavailable, Message: err.Error()}
	}
	_ = os.RemoveAll(filepath.Join(dir, ".git"))
	if err := checkTree(dir, m.cfg.Limits); err != nil {
		cleanup()
		return nil, err
	}
	s := &staged{dir: dir}
	if err := m.verifyStaged(ctx, s); err != nil {
		cleanup()
		return nil, err
	}
	return s, nil
}

// verifyStaged parses the manifest, verifies the signature against policy and
// checks the module compiles and satisfies the ABI.
func (m *Manager) verifyStaged(ctx context.Context, s *staged) error {
	man, err := readManifest(s.dir)
	if err != nil {
		var ve *ValidationError
		if errors.As(err, &ve) || errors.Is(err, os.ErrNotExist) {
			return &contracts.Error{Code: contracts.ErrInvalid, Message: err.Error()}
		}
		return &contracts.Error{Code: contracts.ErrInvalid, Message: "manifest: " + err.Error()}
	}
	for _, f := range append([]string{man.Entry}, man.Data...) {
		st, err := os.Lstat(filepath.Join(s.dir, filepath.FromSlash(f)))
		if err != nil || !st.Mode().IsRegular() {
			return &contracts.Error{Code: contracts.ErrInvalid, Message: fmt.Sprintf("package file %q missing", f)}
		}
	}
	sig, err := m.cfg.Trust.Verify(s.dir)
	if err != nil {
		return &contracts.Error{Code: contracts.ErrForbidden, Message: err.Error()}
	}
	if !sig.Signed && !m.cfg.AllowUnsigned {
		return &contracts.Error{Code: contracts.ErrForbidden, Message: "plugin is not signed by a trusted key (" + sig.Warning + ") and unsigned plugins are not allowed"}
	}
	// Compile-check without instantiating (results land in the cache, so a
	// later enable is fast).
	l, err := m.engine.Load(ctx, man, s.dir, "", Capabilities{})
	if err != nil {
		return &contracts.Error{Code: contracts.ErrInvalid, Message: "module: " + err.Error()}
	}
	_ = l.Close(ctx)
	s.manifest, s.sig = man, sig
	return nil
}

// versionName is the on-disk directory name of a staged version.
func versionName(man *Manifest, sig SignatureStatus) string {
	return man.Version + "-" + sig.Digest[:12]
}

// commit moves a staged package into the plugin's versions dir.
func (m *Manager) commit(s *staged) (string, error) {
	v := versionName(s.manifest, s.sig)
	dst := m.versionDir(s.manifest.ID, v)
	if _, err := os.Stat(dst); err == nil {
		return v, nil // identical content already present
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return "", err
	}
	if err := os.Rename(s.dir, dst); err != nil {
		return "", err
	}
	s.dir = ""
	return v, nil
}

// ---- operations ----------------------------------------------------------------

// Inspection is the result of Inspect: what would be installed.
type Inspection struct {
	Manifest    *Manifest         `json:"manifest"`
	Permissions PermissionSummary `json:"permissions"`
	Signature   SignatureStatus   `json:"signature"`
}

// Inspect validates an archive and returns its manifest, permission summary
// and signature status without installing (§74: show before install).
func (m *Manager) Inspect(ctx context.Context, r io.Reader) (*Inspection, error) {
	s, err := m.stageArchive(ctx, r)
	if err != nil {
		return nil, err
	}
	defer s.cleanup()
	return m.inspection(s), nil
}

func (m *Manager) inspection(s *staged) *Inspection {
	sum := s.manifest.Summary()
	if s.sig.Warning != "" {
		sum.Warnings = append(sum.Warnings, s.sig.Warning)
	}
	return &Inspection{Manifest: s.manifest, Permissions: sum, Signature: s.sig}
}

// Install installs an uploaded archive. The plugin starts disabled and, if
// it requests any capability, pending approval.
func (m *Manager) Install(ctx context.Context, r io.Reader) (Info, error) {
	s, err := m.stageArchive(ctx, r)
	if err != nil {
		return Info{}, err
	}
	defer s.cleanup()
	return m.install(s, "upload")
}

// InstallGit installs from a Git repository (https only).
func (m *Manager) InstallGit(ctx context.Context, repoURL, ref string) (Info, error) {
	s, err := m.stageGit(ctx, repoURL, ref)
	if err != nil {
		return Info{}, err
	}
	defer os.RemoveAll(filepath.Dir(s.dir))
	src := "git:" + repoURL
	if ref != "" {
		src += "@" + ref
	}
	return m.install(s, src)
}

func (m *Manager) install(s *staged, source string) (Info, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	id := s.manifest.ID
	m.mu.Lock()
	_, exists := m.plugins[id]
	m.mu.Unlock()
	if exists {
		return Info{}, &contracts.Error{Code: contracts.ErrConflict, Message: "plugin " + id + " is already installed; use update"}
	}
	v, err := m.commit(s)
	if err != nil {
		return Info{}, err
	}
	now := m.cfg.Now()
	st := pluginState{ID: id, Current: v, Signatures: map[string]SignatureStatus{v: s.sig},
		Sources: map[string]string{v: source}, InstalledAt: now}
	if len(Escalates(Capabilities{}, s.manifest.Capabilities)) == 0 {
		g := s.manifest.Capabilities // nothing to approve
		st.Granted = &g
	}
	if err := m.saveState(&st); err != nil {
		_ = os.RemoveAll(m.pluginDir(id))
		return Info{}, err
	}
	rec := &record{st: st, manifest: s.manifest}
	m.mu.Lock()
	m.plugins[id] = rec
	m.mu.Unlock()
	m.log.Info("plugin installed", "plugin", id, "version", s.manifest.Version, "signed", s.sig.Signed, "source", source)
	return m.info(rec), nil
}

func (m *Manager) get(id string) (*record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.plugins[id]
	if !ok {
		return nil, &contracts.Error{Code: contracts.ErrNotFound, Message: "plugin " + id + " not found"}
	}
	return rec, nil
}

// Approve grants the capabilities requested by the plugin's current version
// or, if an update awaits approval, approves and activates that update.
// version (optional) must match the version being approved, so a UI cannot
// approve something other than what it displayed.
func (m *Manager) Approve(ctx context.Context, id, version string) (Info, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	rec, err := m.get(id)
	if err != nil {
		return Info{}, err
	}
	if rec.st.Pending != "" {
		if version != "" && version != rec.pending.Version {
			return Info{}, &contracts.Error{Code: contracts.ErrConflict, Message: "pending update is version " + rec.pending.Version}
		}
		g := rec.pending.Capabilities
		err := m.activate(ctx, rec, rec.st.Pending, rec.pending, &g)
		return m.info(rec), err
	}
	if version != "" && version != rec.manifest.Version {
		return Info{}, &contracts.Error{Code: contracts.ErrConflict, Message: "installed version is " + rec.manifest.Version}
	}
	g := rec.manifest.Capabilities
	st := rec.st
	st.Granted = &g
	if err := m.saveState(&st); err != nil {
		return Info{}, err
	}
	m.mu.Lock()
	rec.st = st
	m.mu.Unlock()
	m.log.Info("plugin grants approved", "plugin", id, "version", rec.manifest.Version)
	return m.info(rec), nil
}

func (rec *record) approved() bool {
	return rec.st.Granted != nil && len(Escalates(*rec.st.Granted, rec.manifest.Capabilities)) == 0
}

// Enable loads the plugin. Its grants must be approved.
func (m *Manager) Enable(ctx context.Context, id string) (Info, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	rec, err := m.get(id)
	if err != nil {
		return Info{}, err
	}
	if !rec.approved() {
		return m.info(rec), &contracts.Error{Code: contracts.ErrApprovalRequired, Message: "plugin permissions must be approved first",
			Details: map[string]any{"permissions": rec.manifest.Summary()}}
	}
	if rec.loaded == nil {
		if err := m.load(ctx, rec); err != nil {
			return m.info(rec), &contracts.Error{Code: contracts.ErrUnavailable, Message: "load failed: " + err.Error()}
		}
	}
	st := rec.st
	st.Enabled = true
	if err := m.saveState(&st); err != nil {
		return Info{}, err
	}
	m.mu.Lock()
	rec.st = st
	m.mu.Unlock()
	return m.info(rec), nil
}

// Disable unloads the plugin and keeps it installed.
func (m *Manager) Disable(ctx context.Context, id string) (Info, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	rec, err := m.get(id)
	if err != nil {
		return Info{}, err
	}
	m.unload(ctx, rec)
	st := rec.st
	st.Enabled = false
	if err := m.saveState(&st); err != nil {
		return Info{}, err
	}
	m.mu.Lock()
	rec.st = st
	rec.err = ""
	m.mu.Unlock()
	return m.info(rec), nil
}

// load compiles the current version with its granted capabilities.
func (m *Manager) load(ctx context.Context, rec *record) error {
	if !rec.approved() {
		m.setErr(rec, "permissions not approved")
		return errors.New("permissions not approved")
	}
	id := rec.st.ID
	l, err := m.engine.Load(ctx, rec.manifest, m.versionDir(id, rec.st.Current), m.pluginDir(id), *rec.st.Granted)
	if err == nil {
		if err = l.Warm(ctx); err != nil {
			_ = l.Close(ctx)
		}
	}
	if err != nil {
		m.setErr(rec, err.Error())
		return err
	}
	m.mu.Lock()
	rec.loaded, rec.err = l, ""
	m.mu.Unlock()
	return nil
}

func (m *Manager) setErr(rec *record, msg string) {
	m.mu.Lock()
	rec.err = msg
	m.mu.Unlock()
}

func (m *Manager) unload(ctx context.Context, rec *record) {
	m.mu.Lock()
	l := rec.loaded
	rec.loaded = nil
	m.mu.Unlock()
	if l != nil {
		_ = l.Close(ctx)
	}
}

// Update installs a new version from an archive. Without capability
// escalation it is activated atomically (with automatic rollback if it fails
// to load); with escalation it waits for Approve while the old version keeps
// running.
func (m *Manager) Update(ctx context.Context, id string, r io.Reader) (Info, error) {
	s, err := m.stageArchive(ctx, r)
	if err != nil {
		return Info{}, err
	}
	defer s.cleanup()
	return m.update(ctx, id, s, "upload")
}

// UpdateGit updates from a Git repository.
func (m *Manager) UpdateGit(ctx context.Context, id, repoURL, ref string) (Info, error) {
	s, err := m.stageGit(ctx, repoURL, ref)
	if err != nil {
		return Info{}, err
	}
	defer os.RemoveAll(filepath.Dir(s.dir))
	src := "git:" + repoURL
	if ref != "" {
		src += "@" + ref
	}
	return m.update(ctx, id, s, src)
}

func (m *Manager) update(ctx context.Context, id string, s *staged, source string) (Info, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	rec, err := m.get(id)
	if err != nil {
		return Info{}, err
	}
	if s.manifest.ID != id {
		return Info{}, &contracts.Error{Code: contracts.ErrInvalid, Message: "package id " + s.manifest.ID + " does not match " + id}
	}
	v := versionName(s.manifest, s.sig)
	if v == rec.st.Current {
		return m.info(rec), &contracts.Error{Code: contracts.ErrConflict, Message: "this version is already installed"}
	}
	if _, err := m.commit(s); err != nil {
		return Info{}, err
	}
	st := rec.st
	st.Signatures = cloneMap(st.Signatures)
	st.Sources = cloneMap(st.Sources)
	st.Signatures[v] = s.sig
	st.Sources[v] = source
	var granted Capabilities
	if st.Granted != nil {
		granted = *st.Granted
	}
	if esc := Escalates(granted, s.manifest.Capabilities); len(esc) > 0 {
		old := st.Pending
		st.Pending = v
		if err := m.saveState(&st); err != nil {
			return Info{}, err
		}
		m.mu.Lock()
		rec.st, rec.pending = st, s.manifest
		m.mu.Unlock()
		if old != "" && old != v {
			_ = os.RemoveAll(m.versionDir(id, old))
		}
		m.log.Info("plugin update requires re-approval", "plugin", id, "version", s.manifest.Version, "escalations", esc)
		return m.info(rec), nil
	}
	m.mu.Lock()
	rec.st = st
	m.mu.Unlock()
	if err := m.activate(ctx, rec, v, s.manifest, st.Granted); err != nil {
		return m.info(rec), err
	}
	return m.info(rec), nil
}

func cloneMap[V any](in map[string]V) map[string]V {
	out := make(map[string]V, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

// activate swaps Current to version v (Previous = old Current) and reloads
// if enabled. If the new version fails to load, state is restored and the
// old version reloaded (rollback). Caller holds opMu.
func (m *Manager) activate(ctx context.Context, rec *record, v string, man *Manifest, granted *Capabilities) error {
	oldSt, oldMan := rec.st, rec.manifest
	st := rec.st
	st.Signatures, st.Sources = cloneMap(st.Signatures), cloneMap(st.Sources)
	dropPrev := st.Previous
	st.Previous, st.Current = st.Current, v
	if st.Pending == v {
		st.Pending = ""
	}
	if granted != nil {
		g := *granted
		st.Granted = &g
	}
	wasLoaded := rec.loaded != nil
	m.mu.Lock()
	rec.st, rec.manifest = st, man
	if st.Pending == "" {
		rec.pending = nil
	}
	m.mu.Unlock()
	if wasLoaded || st.Enabled {
		m.unload(ctx, rec)
		if err := m.load(ctx, rec); err != nil {
			// Roll back to the previous version.
			m.mu.Lock()
			rec.st, rec.manifest = oldSt, oldMan
			m.mu.Unlock()
			if wasLoaded {
				if lerr := m.load(ctx, rec); lerr != nil {
					m.log.Error("rollback reload failed", "plugin", rec.st.ID, "err", lerr)
				}
			}
			if v != oldSt.Current && v != oldSt.Previous {
				_ = os.RemoveAll(m.versionDir(rec.st.ID, v))
				delete(rec.st.Signatures, v)
				delete(rec.st.Sources, v)
			}
			if oldSt.Pending == v {
				rec.st.Pending, rec.pending = "", nil
			}
			_ = m.saveState(&rec.st)
			m.log.Warn("plugin update rolled back", "plugin", rec.st.ID, "err", err)
			return &contracts.Error{Code: contracts.ErrUnavailable, Message: "new version failed to load and was rolled back: " + err.Error()}
		}
	}
	if err := m.saveState(&st); err != nil {
		return err
	}
	if dropPrev != "" && dropPrev != st.Current && dropPrev != st.Previous {
		_ = os.RemoveAll(m.versionDir(st.ID, dropPrev))
		m.mu.Lock()
		delete(rec.st.Signatures, dropPrev)
		delete(rec.st.Sources, dropPrev)
		m.mu.Unlock()
		_ = m.saveState(&rec.st)
	}
	m.log.Info("plugin version activated", "plugin", st.ID, "version", man.Version)
	return nil
}

// Rollback switches back to the previous version. If the previous version
// needs capabilities that are no longer granted, approval is required.
func (m *Manager) Rollback(ctx context.Context, id string) (Info, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	rec, err := m.get(id)
	if err != nil {
		return Info{}, err
	}
	if rec.st.Previous == "" {
		return m.info(rec), &contracts.Error{Code: contracts.ErrConflict, Message: "no previous version to roll back to"}
	}
	man, err := readManifest(m.versionDir(id, rec.st.Previous))
	if err != nil {
		return m.info(rec), err
	}
	var granted Capabilities
	if rec.st.Granted != nil {
		granted = *rec.st.Granted
	}
	if esc := Escalates(granted, man.Capabilities); len(esc) > 0 {
		return m.info(rec), &contracts.Error{Code: contracts.ErrApprovalRequired, Message: "previous version needs re-approval",
			Details: map[string]any{"escalations": esc}}
	}
	if err := m.activate(ctx, rec, rec.st.Previous, man, nil); err != nil {
		return m.info(rec), err
	}
	return m.info(rec), nil
}

// Remove unloads and deletes the plugin including its KV store.
func (m *Manager) Remove(ctx context.Context, id string) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	rec, err := m.get(id)
	if err != nil {
		return err
	}
	m.unload(ctx, rec)
	m.mu.Lock()
	delete(m.plugins, id)
	m.mu.Unlock()
	// Rename first so a crash mid-delete never leaves a half plugin behind.
	trash := filepath.Join(m.cfg.Dir, ".staging", "rm-"+id+"-"+newID()[:8])
	if err := os.Rename(m.pluginDir(id), trash); err != nil {
		return err
	}
	m.log.Info("plugin removed", "plugin", id)
	return os.RemoveAll(trash)
}

// ---- queries -------------------------------------------------------------------

// PendingUpdate describes an update waiting for approval.
type PendingUpdate struct {
	Version     string            `json:"version"`
	Escalations []string          `json:"escalations"`
	Permissions PermissionSummary `json:"permissions"`
	Signature   SignatureStatus   `json:"signature"`
}

// Info is the API view of an installed plugin.
type Info struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Version         string            `json:"version"`
	Author          string            `json:"author,omitempty"`
	Description     string            `json:"description,omitempty"`
	ExtensionPoints []ExtensionPoint  `json:"extension_points"`
	Status          Status            `json:"status"`
	Enabled         bool              `json:"enabled"`
	Approved        bool              `json:"approved"`
	Signature       SignatureStatus   `json:"signature"`
	Source          string            `json:"source,omitempty"`
	Permissions     PermissionSummary `json:"permissions"`
	Granted         *Capabilities     `json:"granted,omitempty"`
	Limits          Limits            `json:"limits"`
	PreviousVersion string            `json:"previous_version,omitempty"`
	PendingUpdate   *PendingUpdate    `json:"pending_update,omitempty"`
	Error           string            `json:"error,omitempty"`
	InstalledAt     time.Time         `json:"installed_at"`
	UpdatedAt       time.Time         `json:"updated_at"`
	Stats           *Stats            `json:"stats,omitempty"`
}

func (m *Manager) info(rec *record) Info {
	m.mu.Lock()
	defer m.mu.Unlock()
	man := rec.manifest
	sig := rec.st.Signatures[rec.st.Current]
	sum := man.Summary()
	if sig.Warning != "" {
		sum.Warnings = append(sum.Warnings, sig.Warning)
	}
	in := Info{ID: man.ID, Name: man.Name, Version: man.Version, Author: man.Author, Description: man.Description,
		ExtensionPoints: man.ExtensionPoints, Enabled: rec.st.Enabled, Approved: rec.approved(), Signature: sig,
		Source: rec.st.Sources[rec.st.Current], Permissions: sum, Granted: rec.st.Granted, Limits: man.Limits,
		Error: rec.err, InstalledAt: rec.st.InstalledAt, UpdatedAt: rec.st.UpdatedAt}
	if rec.st.Previous != "" {
		in.PreviousVersion = rec.st.Previous
	}
	switch {
	case rec.st.Pending != "" && rec.pending != nil:
		in.Status = StatusUpdatePendingApproval
	case !in.Approved:
		in.Status = StatusPendingApproval
	case rec.st.Enabled && rec.loaded != nil:
		in.Status = StatusEnabled
	case rec.st.Enabled:
		in.Status = StatusError
	default:
		in.Status = StatusDisabled
	}
	if rec.pending != nil && rec.st.Pending != "" {
		var g Capabilities
		if rec.st.Granted != nil {
			g = *rec.st.Granted
		}
		psig := rec.st.Signatures[rec.st.Pending]
		psum := rec.pending.Summary()
		if psig.Warning != "" {
			psum.Warnings = append(psum.Warnings, psig.Warning)
		}
		in.PendingUpdate = &PendingUpdate{Version: rec.pending.Version, Escalations: Escalates(g, rec.pending.Capabilities),
			Permissions: psum, Signature: psig}
	}
	if rec.loaded != nil {
		s := rec.loaded.Stats()
		in.Stats = &s
	}
	return in
}

// Get returns one plugin.
func (m *Manager) Get(id string) (Info, error) {
	rec, err := m.get(id)
	if err != nil {
		return Info{}, err
	}
	return m.info(rec), nil
}

// Requested returns the capabilities requested by the manifest of the
// plugin's current version (what an approval of it would grant).
func (m *Manager) Requested(id string) (Capabilities, error) {
	rec, err := m.get(id)
	if err != nil {
		return Capabilities{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec.manifest == nil {
		return Capabilities{}, nil
	}
	return rec.manifest.Capabilities, nil
}

// List returns all plugins sorted by id.
func (m *Manager) List() []Info {
	m.mu.Lock()
	recs := make([]*record, 0, len(m.plugins))
	for _, r := range m.plugins {
		recs = append(recs, r)
	}
	m.mu.Unlock()
	sort.Slice(recs, func(i, j int) bool { return recs[i].st.ID < recs[j].st.ID })
	out := make([]Info, 0, len(recs))
	for _, r := range recs {
		out = append(out, m.info(r))
	}
	return out
}

// Loaded returns the running plugin, or nil.
func (m *Manager) Loaded(id string) *Loaded {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r, ok := m.plugins[id]; ok {
		return r.loaded
	}
	return nil
}

// running returns enabled loaded plugins implementing ep, sorted by id.
func (m *Manager) running(ep ExtensionPoint) []*Loaded {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*Loaded
	for _, r := range m.plugins {
		if r.loaded != nil && r.manifest.Has(ep) {
			out = append(out, r.loaded)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Manifest.ID < out[j].Manifest.ID })
	return out
}

// Fingerprinters returns adapters for all running fingerprinter plugins.
func (m *Manager) Fingerprinters() []*Fingerprinter {
	var out []*Fingerprinter
	for _, l := range m.running(EPFingerprinter) {
		out = append(out, NewFingerprinter(l.Manifest.ID, l))
	}
	return out
}

// EventParsers returns adapters for running event_parser plugins.
func (m *Manager) EventParsers() []*EventParser {
	var out []*EventParser
	for _, l := range m.running(EPEventParser) {
		out = append(out, NewEventParser(l.Manifest.ID, l))
	}
	return out
}

// WorkflowSteps returns adapters for running workflow_step / macro_step plugins.
func (m *Manager) WorkflowSteps() []*WorkflowStep {
	seen := map[string]bool{}
	var out []*WorkflowStep
	for _, ep := range []ExtensionPoint{EPWorkflowStep, EPMacroStep} {
		for _, l := range m.running(ep) {
			if !seen[l.Manifest.ID] {
				seen[l.Manifest.ID] = true
				out = append(out, NewWorkflowStep(l.Manifest.ID, l))
			}
		}
	}
	return out
}

// RiskRuleProviders returns adapters for running risk_rules plugins.
func (m *Manager) RiskRuleProviders() []*RiskRulesProvider {
	var out []*RiskRulesProvider
	for _, l := range m.running(EPRiskRules) {
		out = append(out, NewRiskRulesProvider(l.Manifest.ID, l))
	}
	return out
}

// MCPToolProviders returns adapters for running mcp_tools plugins that hold
// the mcp.expose grant.
func (m *Manager) MCPToolProviders() []*MCPToolsProvider {
	var out []*MCPToolsProvider
	for _, l := range m.running(EPMCPTools) {
		if l.grants.MCPExpose {
			out = append(out, NewMCPToolsProvider(l.Manifest.ID, l))
		}
	}
	return out
}

// PCAPConverters lists running console_to_pcap plugin ids.
func (m *Manager) PCAPConverters() []string {
	var out []string
	for _, l := range m.running(EPConsoleToPCAP) {
		out = append(out, l.Manifest.ID)
	}
	return out
}

// PCAPConverter returns a converter bound to one pinned instance of plugin
// id; call release when done.
func (m *Manager) PCAPConverter(ctx context.Context, id string) (conv *ConsoleToPCAP, release func(), err error) {
	l := m.Loaded(id)
	if l == nil || !l.Manifest.Has(EPConsoleToPCAP) {
		return nil, nil, &contracts.Error{Code: contracts.ErrNotFound, Message: "no running console_to_pcap plugin " + id}
	}
	p, err := l.Pin(ctx)
	if err != nil {
		return nil, nil, err
	}
	return NewConsoleToPCAP(id, p), p.Close, nil
}

// DataFile returns a declared data file of an installed plugin (used by
// data-driven extension points: highlighter, cli_library, ...).
func (m *Manager) DataFile(id, name string) ([]byte, error) {
	rec, err := m.get(id)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	man, cur := rec.manifest, rec.st.Current
	m.mu.Unlock()
	found := false
	for _, d := range man.Data {
		if d == name {
			found = true
		}
	}
	if !found {
		return nil, &contracts.Error{Code: contracts.ErrNotFound, Message: "data file not declared"}
	}
	b, err := readInRoot(m.versionDir(id, cur), name)
	if err != nil {
		return nil, &contracts.Error{Code: contracts.ErrNotFound, Message: err.Error()}
	}
	return b, nil
}
