package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/bundle"
	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/obs"
)

// Defaults.
const (
	DefaultStateDir       = "/var/lib/csd/updates"
	DefaultVendorDir      = "/var/lib/csd/vendor-profiles"
	DefaultMaxUploadBytes = 2 << 30
	DefaultMaxUploads     = 2
	DefaultHistoryMax     = 50
	DefaultGateTimeout    = 180 * time.Second
	DefaultGateStable     = 30 * time.Second
	DefaultGatePoll       = 5 * time.Second
	DefaultReserveBytes   = 64 << 20
)

// Config configures a Service. Only StateDir is required; every integration is optional and the
// corresponding feature reports `unavailable` when it is missing.
type Config struct {
	StateDir  string             // uploads/, images/, tmp/, jobs.json (csd-writable)
	VendorDir string             // vendor profile releases + current symlink ("" = vendor targets unsupported)
	TrustDir  string             // trusted *.pub keys, re-read for every verification (default bundle.DefaultTrustDir)
	Trust     *bundle.TrustStore // fixed trust store instead of TrustDir (tests)
	Arch      string             // default bundle.HostArch()
	Version   func() string      // running version, default obs.Version
	Installer SystemInstaller    // core targets + rollback
	Backup    BackupCreator      // mandatory pre-update backup
	Reload    func() error       // reloads the vendor store after a switch
	Plugins   PluginInstaller    // plugin targets
	Images    BundleImageLoader  // optional agent image loader; without it images are only staged
	OS        OSPackages         // OS package listing/upgrade
	Health    HealthFunc         // stack health for the gate (nil = always healthy)
	Events    events.Publisher   // optional
	Channel   *ChannelConfig     // optional online channel (§77); never contacted automatically
	FreeSpace func(path string) (uint64, error)

	MaxUploadBytes  int64
	MaxUploads      int
	HistoryMax      int
	ReserveBytes    int64 // free space that must remain after an upload/apply
	GateTimeout     time.Duration
	GateStable      time.Duration
	GatePoll        time.Duration
	RollbackWait    time.Duration // how long a requested rollback may take before the job is failed (default GateTimeout+60s)
	DownloadTimeout time.Duration // overall online download deadline (default 30m + 1s per 100 KiB)
	Now             func() time.Time
	Logger          *slog.Logger
}

// Service runs update jobs. Create with New, call Start once.
type Service struct {
	cfg Config
	log *slog.Logger

	mu      sync.Mutex
	uploads map[string]*Upload
	current *Job
	history []Job
	busy    bool
	runCtx  context.Context
	wg      sync.WaitGroup
}

// ErrBusy is returned when another update job is running.
var ErrBusy = &contracts.Error{Code: contracts.ErrConflict, Message: "another update job is running"}

func errf(code contracts.ErrorCode, format string, a ...any) error {
	return &contracts.Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// New validates cfg, creates the state directories and loads persisted uploads and jobs.
func New(cfg Config) (*Service, error) {
	if cfg.StateDir == "" {
		return nil, errors.New("update: StateDir required")
	}
	if cfg.TrustDir == "" {
		cfg.TrustDir = bundle.DefaultTrustDir
	}
	if cfg.Arch == "" {
		cfg.Arch = bundle.HostArch()
	}
	if cfg.Version == nil {
		cfg.Version = func() string { return obs.Version }
	}
	if cfg.FreeSpace == nil {
		cfg.FreeSpace = freeSpace
	}
	if cfg.MaxUploadBytes <= 0 {
		cfg.MaxUploadBytes = DefaultMaxUploadBytes
	}
	if cfg.MaxUploads <= 0 {
		cfg.MaxUploads = DefaultMaxUploads
	}
	if cfg.HistoryMax <= 0 {
		cfg.HistoryMax = DefaultHistoryMax
	}
	if cfg.ReserveBytes <= 0 {
		cfg.ReserveBytes = DefaultReserveBytes
	}
	if cfg.GateTimeout <= 0 {
		cfg.GateTimeout = DefaultGateTimeout
	}
	if cfg.GateStable <= 0 {
		cfg.GateStable = DefaultGateStable
	}
	if cfg.GatePoll <= 0 {
		cfg.GatePoll = DefaultGatePoll
	}
	if cfg.RollbackWait <= 0 {
		cfg.RollbackWait = cfg.GateTimeout + time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	for _, d := range []string{cfg.StateDir, uploadsDir(cfg), filepath.Join(cfg.StateDir, "tmp"), filepath.Join(cfg.StateDir, "images")} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, err
		}
	}
	s := &Service{cfg: cfg, log: cfg.Logger.With("svc", "update"), uploads: map[string]*Upload{}, runCtx: context.Background()}
	if err := s.loadUploads(); err != nil {
		return nil, err
	}
	if err := s.loadJobs(); err != nil {
		return nil, err
	}
	return s, nil
}

func uploadsDir(cfg Config) string { return filepath.Join(cfg.StateDir, "uploads") }
func (s *Service) tmpDir() string  { return filepath.Join(s.cfg.StateDir, "tmp") }
func (s *Service) jobsPath() string {
	return filepath.Join(s.cfg.StateDir, "jobs.json")
}

func (s *Service) trust() (*bundle.TrustStore, error) {
	if s.cfg.Trust != nil {
		return s.cfg.Trust, nil
	}
	return bundle.LoadTrustDir(s.cfg.TrustDir)
}

// Start resumes a job interrupted by a restart (typically the health gate after a core
// activation) and binds background jobs to ctx. Call once.
func (s *Service) Start(ctx context.Context) {
	s.mu.Lock()
	s.runCtx = ctx
	j := s.current
	s.mu.Unlock()
	if j == nil || j.Done() {
		return
	}
	cur := s.cfg.Version()
	switch {
	case j.Kind == KindApply && j.State == StateHealthGate:
		s.mu.Lock()
		s.busy = true
		s.mu.Unlock()
		s.wg.Go(func() { s.runGate(ctx, j.ID) })
	case j.State == StateRollingBack && j.Kind == KindApply:
		if !sameVersion(cur, j.ToVersion) {
			s.finish(j.ID, StateRolledBack, "rolled back to "+cur, "")
		} else {
			s.finish(j.ID, StateFailed, "", "rollback did not take effect: still running "+cur)
		}
	case j.Kind == KindRollback:
		if !sameVersion(cur, j.FromVersion) {
			s.finish(j.ID, StateSucceeded, "rolled back to "+cur, "")
		} else {
			s.finish(j.ID, StateFailed, "", "rollback did not take effect: still running "+cur)
		}
	default:
		s.finish(j.ID, StateFailed, "", "interrupted by a restart during step "+j.Step+"; the steps before activation are idempotent, apply again")
	}
}

// sameVersion compares release versions semantically, so the link-time "v1.5.0" (git describe)
// or "1.5.0+abc" (dev build) matches the manifest's "1.5.0".
func sameVersion(a, b string) bool {
	if a == b {
		return true
	}
	return bundle.CompareVersions(a, b) == 0 && a != "" && b != ""
}

// Wait blocks until background jobs have finished (tests, shutdown).
func (s *Service) Wait() { s.wg.Wait() }

// ---- persistence ----

type persisted struct {
	Current *Job  `json:"current,omitempty"`
	History []Job `json:"history,omitempty"`
}

func (s *Service) loadJobs() error {
	b, err := os.ReadFile(s.jobsPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var p persisted
	if err := json.Unmarshal(b, &p); err != nil {
		s.log.Warn("update: ignoring corrupt jobs.json", "err", err)
		return nil
	}
	s.current, s.history = p.Current, p.History
	if len(s.history) > s.cfg.HistoryMax {
		s.history = s.history[len(s.history)-s.cfg.HistoryMax:]
	}
	return nil
}

// saveLocked persists jobs; s.mu must be held.
func (s *Service) saveLocked() {
	b, err := json.MarshalIndent(persisted{Current: s.current, History: s.history}, "", " ")
	if err == nil {
		err = writeFileAtomic(s.jobsPath(), b, 0o640)
	}
	if err != nil {
		s.log.Error("update: persisting jobs failed", "err", err)
	}
}

func (s *Service) loadUploads() error {
	ents, err := os.ReadDir(uploadsDir(s.cfg))
	if err != nil {
		return err
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(uploadsDir(s.cfg), e.Name()))
		if err != nil {
			return err
		}
		var u Upload
		if json.Unmarshal(b, &u) != nil || !validUploadID(u.ID) {
			continue
		}
		u.Path = s.uploadPath(u.ID)
		if _, err := os.Stat(u.Path); err != nil {
			continue
		}
		s.uploads[u.ID] = &u
	}
	return nil
}

func (s *Service) uploadPath(id string) string { return filepath.Join(uploadsDir(s.cfg), id+".csdb") }

var uploadIDRE = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{26}$`)

func validUploadID(id string) bool { return uploadIDRE.MatchString(id) }

// ---- events ----

func (s *Service) emit(typ, severity, msg string, data map[string]any) {
	if s.cfg.Events == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.cfg.Events.Publish(ctx, contracts.Event{
		ID: ulid.Make().String(), TS: s.cfg.Now().UTC(), Severity: severity, Category: "update",
		Type: typ, Message: msg, Data: data,
	})
	if err != nil {
		s.log.Warn("update: publishing event failed", "type", typ, "err", err)
	}
}

// ---- uploads ----

// Upload streams a bundle into the state dir, verifies it completely and keeps it for Apply.
// size is the expected length or -1 when unknown. With keep=false the verified bundle is
// removed again (inspection only).
func (s *Service) Upload(ctx context.Context, r io.Reader, size int64, source string, keep bool) (*Upload, error) {
	if size > s.cfg.MaxUploadBytes {
		return nil, errf(contracts.ErrResourceLimit, "bundle larger than %d bytes", s.cfg.MaxUploadBytes)
	}
	s.mu.Lock()
	n := len(s.uploads)
	s.mu.Unlock()
	if keep && n >= s.cfg.MaxUploads {
		return nil, errf(contracts.ErrResourceLimit, "at most %d uploaded bundles are kept; delete one first", s.cfg.MaxUploads)
	}
	if err := s.checkSpace(max(size, 0)); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(s.tmpDir(), "upload-*.csdb")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	written, err := io.CopyBuffer(tmp, io.LimitReader(ctxReader{ctx, r}, s.cfg.MaxUploadBytes+1), make([]byte, 32<<10))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	if written > s.cfg.MaxUploadBytes {
		return nil, errf(contracts.ErrResourceLimit, "bundle larger than %d bytes", s.cfg.MaxUploadBytes)
	}
	if size >= 0 && written != size {
		return nil, errf(contracts.ErrInvalid, "upload truncated: got %d of %d bytes", written, size)
	}
	ts, err := s.trust()
	if err != nil {
		return nil, err
	}
	v, err := bundle.VerifyFile(tmp.Name(), ts, nil)
	if err != nil {
		s.emit("update.verify_failed", "warning", "update bundle verification failed: "+err.Error(), map[string]any{"source": source})
		return nil, errf(contracts.ErrInvalid, "bundle verification failed: %v", err)
	}
	u := &Upload{ID: ulid.Make().String(), Size: written, Source: source, UploadedAt: s.cfg.Now().UTC(),
		KeyID: v.KeyID.String(), Manifest: v.Manifest}
	u.Plan = s.plan(v.Manifest)
	if !keep {
		return u, nil
	}
	u.Path = s.uploadPath(u.ID)
	meta, _ := json.MarshalIndent(u, "", " ")
	if err := os.Rename(tmp.Name(), u.Path); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(filepath.Join(uploadsDir(s.cfg), u.ID+".json"), meta, 0o640); err != nil {
		os.Remove(u.Path)
		return nil, err
	}
	s.mu.Lock()
	s.uploads[u.ID] = u
	s.mu.Unlock()
	s.emit("update.staged", "info", fmt.Sprintf("update bundle %s %s verified (key %s)", v.Manifest.Product, v.Manifest.Version, u.KeyID),
		map[string]any{"upload_id": u.ID, "version": v.Manifest.Version, "bundle_id": v.Manifest.BundleID})
	return u, nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func (s *Service) checkSpace(need int64) error {
	free, err := s.cfg.FreeSpace(s.cfg.StateDir)
	if err != nil {
		return fmt.Errorf("update: free space check: %w", err)
	}
	if uint64(need)+uint64(s.cfg.ReserveBytes) > free {
		return errf(contracts.ErrResourceLimit, "not enough free space in %s: need %d bytes plus %d reserve, %d free",
			s.cfg.StateDir, need, s.cfg.ReserveBytes, free)
	}
	return nil
}

// plan computes what Apply would do on this host.
func (s *Service) plan(m *bundle.Manifest) []TargetResult {
	cur := s.cfg.Version()
	out := make([]TargetResult, 0, len(m.Targets))
	for _, t := range m.Targets {
		r := TargetResult{Kind: t.Kind, ID: t.ID, Version: t.EffectiveVersion(m), Arch: t.Arch, Status: "pending"}
		switch {
		case !t.AppliesTo(s.cfg.Arch):
			r.Status, r.Note = "skipped", "not for "+s.cfg.Arch
		case t.Kind == bundle.KindCore && sameVersion(r.Version, cur):
			r.Status, r.Note = "skipped", "already installed"
		case t.Kind == bundle.KindCore && s.cfg.Installer == nil,
			t.Kind == bundle.KindPlugins && s.cfg.Plugins == nil,
			t.Kind == bundle.KindVendorProfiles && s.cfg.VendorDir == "":
			r.Status, r.Note = "skipped", "not supported by this deployment"
		case t.Kind == bundle.KindVendorProfiles && s.vendorCurrent() == r.Version:
			r.Status, r.Note = "skipped", "already installed"
		}
		out = append(out, r)
	}
	return out
}

// Uploads lists the kept bundles, newest first.
func (s *Service) Uploads() []Upload {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Upload, 0, len(s.uploads))
	for _, u := range s.uploads {
		c := *u
		c.Plan = s.plan(u.Manifest)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out
}

// GetUpload returns one uploaded bundle with its current plan.
func (s *Service) GetUpload(id string) (*Upload, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.uploads[id]
	if !ok {
		return nil, errf(contracts.ErrNotFound, "upload %q not found", id)
	}
	c := *u
	c.Plan = s.plan(u.Manifest)
	return &c, nil
}

// DeleteUpload removes an uploaded bundle unless a running job uses it.
func (s *Service) DeleteUpload(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.uploads[id]
	if !ok {
		return errf(contracts.ErrNotFound, "upload %q not found", id)
	}
	if s.busy && s.current != nil && s.current.UploadID == id {
		return errf(contracts.ErrConflict, "upload %q is in use by job %s", id, s.current.ID)
	}
	delete(s.uploads, id)
	os.Remove(u.Path)
	os.Remove(filepath.Join(uploadsDir(s.cfg), id+".json"))
	return nil
}

// ---- jobs ----

// Status is the service overview.
type Status struct {
	Version      string        `json:"version"`
	Arch         string        `json:"arch"`
	Busy         bool          `json:"busy"`
	Job          *Job          `json:"job,omitempty"`
	Install      *InstallState `json:"install,omitempty"`
	InstallError string        `json:"install_error,omitempty"`
	// CurrentVersion / PreviousVersion / RollbackAvailable are the flat form the web UI renders:
	// the agent's installed releases (current/previous symlinks), with the running binary's
	// version as the fallback for current when the agent cannot be asked.
	CurrentVersion    string `json:"current_version"`
	PreviousVersion   string `json:"previous_version,omitempty"`
	RollbackAvailable bool   `json:"rollback_available"`
	ChannelConfigured bool   `json:"channel_configured"`
	OSPackages        bool   `json:"os_packages"`
}

// Status reports the running version, the current/last job and (if available) the agent state.
func (s *Service) Status(ctx context.Context) Status {
	s.mu.Lock()
	st := Status{Version: s.cfg.Version(), Arch: s.cfg.Arch, Busy: s.busy,
		ChannelConfigured: s.cfg.Channel != nil && s.cfg.Channel.URL != "", OSPackages: s.cfg.OS != nil}
	if s.current != nil {
		c := s.current.clone()
		st.Job = &c
	}
	s.mu.Unlock()
	if s.cfg.Installer != nil {
		if is, err := s.cfg.Installer.State(ctx); err == nil {
			st.Install = &is
		} else {
			st.InstallError = err.Error()
		}
	}
	st.CurrentVersion = st.Version
	if st.Install != nil {
		if st.Install.Current != "" {
			st.CurrentVersion = st.Install.Current
		}
		st.PreviousVersion = st.Install.Previous
		st.RollbackAvailable = st.Install.Previous != ""
	}
	return st
}

// Job returns the current job or a historic one.
func (s *Service) Job(id string) (*Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current != nil && s.current.ID == id {
		c := s.current.clone()
		return &c, nil
	}
	for i := range s.history {
		if s.history[i].ID == id {
			c := s.history[i].clone()
			return &c, nil
		}
	}
	return nil, errf(contracts.ErrNotFound, "job %q not found", id)
}

// History returns finished jobs, newest first.
func (s *Service) History() []Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Job, len(s.history))
	for i := range s.history {
		out[len(out)-1-i] = s.history[i].clone()
	}
	return out
}

// clone copies a job including its target slice, so snapshots handed to
// HTTP handlers never share memory with the running job.
func (j Job) clone() Job {
	j.Targets = slices.Clone(j.Targets)
	j.Packages = slices.Clone(j.Packages)
	return j
}

// begin reserves the single job slot and records a new job.
func (s *Service) begin(j *Job) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy {
		return ErrBusy
	}
	now := s.cfg.Now().UTC()
	j.ID = ulid.Make().String()
	j.State = StateRunning
	j.StartedAt, j.UpdatedAt = now, now
	s.busy = true
	s.current = j
	s.saveLocked()
	return nil
}

// update mutates the current job (if it is still id) and persists it.
func (s *Service) update(id string, f func(j *Job)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil || s.current.ID != id {
		return
	}
	f(s.current)
	s.current.UpdatedAt = s.cfg.Now().UTC()
	s.saveLocked()
}

func (s *Service) step(id, step string, progress int) {
	s.update(id, func(j *Job) { j.Step, j.Progress = step, progress })
}

func (s *Service) setTarget(id string, i int, status, note string) {
	s.update(id, func(j *Job) {
		if i >= 0 && i < len(j.Targets) {
			j.Targets[i].Status, j.Targets[i].Note = status, note
		}
	})
}

// finish moves the job to a final state, records it in the history and frees the slot.
func (s *Service) finish(id, state, msg, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil || s.current.ID != id {
		return
	}
	now := s.cfg.Now().UTC()
	j := s.current
	j.State, j.Error, j.UpdatedAt, j.FinishedAt = state, errMsg, now, &now
	if msg != "" {
		j.Message = msg
	}
	if state == StateSucceeded {
		j.Progress = 100
	}
	s.history = append(s.history, *j)
	if len(s.history) > s.cfg.HistoryMax {
		s.history = s.history[len(s.history)-s.cfg.HistoryMax:]
	}
	s.busy = false
	s.saveLocked()
	s.log.Info("update job finished", "job", id, "kind", j.Kind, "state", state, "err", errMsg)
}

func (s *Service) ctx() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.runCtx
}

// ApplyOptions confirm an apply.
type ApplyOptions struct {
	Confirm bool `json:"confirm"`
}

// Apply installs an uploaded bundle as a background job.
func (s *Service) Apply(ctx context.Context, uploadID string, opt ApplyOptions) (*Job, error) {
	if !opt.Confirm {
		return nil, errf(contracts.ErrInvalid, "applying an update requires confirm=true")
	}
	u, err := s.GetUpload(uploadID)
	if err != nil {
		return nil, err
	}
	m := u.Manifest
	cur := s.cfg.Version()
	if m.MinFromVersion != "" && bundle.CompareVersions(cur, m.MinFromVersion) < 0 {
		return nil, errf(contracts.ErrInvalid, "this bundle requires version %s or later; running %s", m.MinFromVersion, cur)
	}
	var core *bundle.Target
	declaresCore := false
	var need int64
	pending := 0
	for i, t := range m.Targets {
		if t.Kind == bundle.KindCore {
			declaresCore = true
		}
		if u.Plan[i].Status != "pending" {
			continue
		}
		pending++
		need += t.Size
		if t.Kind == bundle.KindCore {
			if core != nil {
				return nil, errf(contracts.ErrInvalid, "bundle has more than one core target for %s", s.cfg.Arch)
			}
			tc := t
			core = &tc
		}
	}
	if declaresCore && core == nil && !sameVersion(m.Version, cur) && s.cfg.Installer != nil {
		return nil, errf(contracts.ErrInvalid, "no core target for %s in this bundle", s.cfg.Arch)
	}
	if pending == 0 {
		return nil, errf(contracts.ErrConflict, "nothing to install: every target is already installed or not applicable")
	}
	if core != nil && bundle.CompareVersions(core.EffectiveVersion(m), cur) < 0 {
		return nil, errf(contracts.ErrInvalid, "bundle version %s is older than the running %s; use rollback instead", core.EffectiveVersion(m), cur)
	}
	if s.cfg.Backup == nil {
		return nil, errf(contracts.ErrUnavailable, "pre-update backup is not configured; refusing to update")
	}
	if err := s.checkSpace(need + m.MinFreeBytes); err != nil {
		return nil, err
	}
	j := &Job{Kind: KindApply, Step: "queued", UploadID: u.ID, BundleID: m.BundleID, FromVersion: cur,
		ToVersion: m.Version, Targets: slices.Clone(u.Plan)}
	if core != nil {
		j.ToVersion = core.EffectiveVersion(m)
	}
	if err := s.begin(j); err != nil {
		return nil, err
	}
	c := *j
	rctx := s.ctx()
	s.wg.Go(func() { s.runApply(rctx, j.ID, u) })
	return &c, nil
}

func (s *Service) fail(id, step string, err error) {
	s.emit("update.failed", "error", "update failed at "+step+": "+err.Error(), map[string]any{"job_id": id, "step": step})
	s.finish(id, StateFailed, "", step+": "+err.Error())
}

func (s *Service) runApply(ctx context.Context, id string, u *Upload) {
	s.step(id, "verify", 5)
	ts, err := s.trust()
	if err != nil {
		s.fail(id, "verify", err)
		return
	}
	v, err := bundle.VerifyFile(u.Path, ts, nil)
	if err != nil {
		s.emit("update.verify_failed", "warning", "update bundle verification failed: "+err.Error(), map[string]any{"upload_id": u.ID})
		s.fail(id, "verify", err)
		return
	}
	rot, err := ts.Rotation(v)
	if err != nil {
		s.fail(id, "verify", err)
		return
	}
	var rotReq *TrustRequest
	if !rot.Empty() {
		rotReq = &TrustRequest{}
		for _, k := range rot.Add {
			rotReq.AddKeys = append(rotReq.AddKeys, k.Blob())
		}
		for _, k := range rot.Revoke {
			rotReq.RevokeKeys = append(rotReq.RevokeKeys, k.String())
		}
	}
	s.update(id, func(j *Job) { j.Rotation = rotReq })

	s.step(id, "backup", 15)
	ref, err := s.cfg.Backup.CreatePreUpdate(ctx, "pre-update-"+v.Manifest.Version)
	if err != nil {
		s.emit("update.backup_failed", "error", "pre-update backup failed: "+err.Error(), map[string]any{"job_id": id})
		s.fail(id, "backup", err)
		return
	}
	s.update(id, func(j *Job) { j.BackupRef = ref })

	m := v.Manifest
	plan := s.plan(m)
	coreIdx := -1
	order := []string{bundle.KindVendorProfiles, bundle.KindPlugins, bundle.KindImages}
	prog := 30
	for _, kind := range order {
		for i, t := range m.Targets {
			if t.Kind != kind || plan[i].Status != "pending" {
				continue
			}
			s.step(id, kind+":"+t.Path, prog)
			note, err := s.installTarget(ctx, u.Path, ts, m, t)
			if err != nil {
				s.setTarget(id, i, "failed", err.Error())
				s.fail(id, kind, err)
				return
			}
			s.setTarget(id, i, "installed", note)
			prog = min(prog+5, 55)
		}
	}
	for i, t := range m.Targets {
		if t.Kind == bundle.KindCore && plan[i].Status == "pending" {
			coreIdx = i
		}
	}
	if coreIdx < 0 {
		s.applyRotation(ctx, id)
		s.emit("update.committed", "info", "update "+m.Version+" installed", map[string]any{"job_id": id, "version": m.Version})
		s.finish(id, StateSucceeded, "installed", "")
		return
	}
	t := m.Targets[coreIdx]
	ver := t.EffectiveVersion(m)
	s.step(id, "stage", 60)
	res, err := s.cfg.Installer.Stage(ctx, StageRequest{BundlePath: u.Path, Target: t, Version: ver, BundleID: m.BundleID})
	if err != nil {
		s.setTarget(id, coreIdx, "failed", err.Error())
		s.fail(id, "stage", err)
		return
	}
	s.setTarget(id, coreIdx, "staged", res.Path)

	timeout, stable := s.cfg.GateTimeout, s.cfg.GateStable
	if g := m.HealthGate; g != nil {
		if d, err := time.ParseDuration(g.Timeout); err == nil {
			timeout = d
		}
		if d, err := time.ParseDuration(g.StableFor); err == nil {
			stable = d
		}
	}
	deadline := s.cfg.Now().UTC().Add(timeout)
	// Persist the gate BEFORE activating: activation restarts this process.
	s.update(id, func(j *Job) {
		j.State, j.Step, j.Progress = StateHealthGate, "activate", 75
		j.GateDeadline, j.GateStable = &deadline, stable.String()
	})
	s.emit("update.activated", "notice", "activating csd "+ver+"; the stack restarts", map[string]any{"job_id": id, "version": ver})
	err = s.cfg.Installer.Activate(ctx, ActivateRequest{Version: ver, HealthTimeout: timeout, HealthTimeoutS: timeout.String(),
		BreakingSchema: m.BreakingSchema, BackupRef: ref})
	if err != nil {
		s.setTarget(id, coreIdx, "failed", err.Error())
		s.fail(id, "activate", err)
		return
	}
	s.setTarget(id, coreIdx, "activated", "")
	s.runGate(ctx, id)
}

func (s *Service) installTarget(ctx context.Context, bundlePath string, ts *bundle.TrustStore, m *bundle.Manifest, t bundle.Target) (string, error) {
	switch t.Kind {
	case bundle.KindVendorProfiles:
		return s.installVendor(bundlePath, ts, t, t.EffectiveVersion(m))
	case bundle.KindPlugins:
		tmp, err := s.extractTemp(bundlePath, ts, t)
		if err != nil {
			return "", err
		}
		defer os.Remove(tmp)
		f, err := os.Open(tmp)
		if err != nil {
			return "", err
		}
		defer f.Close()
		return s.cfg.Plugins.InstallPackage(ctx, t.ID, f)
	case bundle.KindImages:
		note := ""
		if s.cfg.Images != nil {
			// The agent verifies the bundle itself and loads the target it verified.
			err := s.cfg.Images.LoadImageFromBundle(ctx, bundlePath, t.Path)
			if err == nil {
				return "loaded " + t.Path + " through the host agent", nil
			}
			if !errors.Is(err, ErrNoImageRuntime) {
				return "", err
			}
			note = "no container runtime on this host; "
		}
		name := fmt.Sprintf("%s_%s_%s.oci.tar", t.ID, t.EffectiveVersion(m), strings.ReplaceAll(orAny(t.Arch), "/", "-"))
		dst := filepath.Join(s.cfg.StateDir, "images", name)
		if _, err := bundle.ExtractTarget(bundlePath, ts, t.Path, dst); err != nil {
			return "", err
		}
		return fmt.Sprintf("%sstaged %s; load it with `docker load -i %s` (or `podman load -i`), then re-render the compose file with the new tag", note, dst, dst), nil
	}
	return "", fmt.Errorf("unsupported target kind %q", t.Kind)
}

func orAny(s string) string {
	if s == "" {
		return "any"
	}
	return s
}

// extractTemp extracts a verified target into the tmp dir and returns its path.
func (s *Service) extractTemp(bundlePath string, ts *bundle.TrustStore, t bundle.Target) (string, error) {
	f, err := os.CreateTemp(s.tmpDir(), "target-*")
	if err != nil {
		return "", err
	}
	f.Close()
	if _, err := bundle.ExtractTarget(bundlePath, ts, t.Path, f.Name()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

// runGate waits for the new version to report healthy for the stability window, then commits.
// It only ever acts when this process runs the target version: the pre-activation process just
// waits to be restarted, and a process that finds itself on the old version after the deadline
// records the agent's rollback instead of requesting another one.
func (s *Service) runGate(ctx context.Context, id string) {
	j, err := s.Job(id)
	if err != nil {
		return
	}
	if s.cfg.Installer == nil {
		s.finish(id, StateFailed, "", "health gate pending but no system installer is configured")
		return
	}
	deadline := s.cfg.Now().Add(s.cfg.GateTimeout)
	if j.GateDeadline != nil {
		deadline = *j.GateDeadline
	}
	stable, err := time.ParseDuration(j.GateStable)
	if err != nil || stable <= 0 {
		stable = s.cfg.GateStable
	}
	s.step(id, "health_gate", 85)
	var okSince time.Time
	tick := time.NewTicker(s.cfg.GatePoll)
	defer tick.Stop()
	for {
		now := s.cfg.Now()
		cur := s.cfg.Version()
		if sameVersion(cur, j.ToVersion) {
			herr := error(nil)
			if s.cfg.Health != nil {
				hctx, cancel := context.WithTimeout(ctx, s.cfg.GatePoll)
				herr = s.cfg.Health(hctx)
				cancel()
			}
			if herr == nil {
				if okSince.IsZero() {
					okSince = now
				}
				if now.Sub(okSince) >= stable {
					s.commit(ctx, id, j.ToVersion)
					return
				}
			} else {
				okSince = time.Time{}
				s.update(id, func(j *Job) { j.Message = "waiting for health: " + herr.Error() })
			}
		}
		if now.After(deadline) {
			s.gateExpired(ctx, id, j, cur)
			return
		}
		select {
		case <-ctx.Done():
			return // shutdown/restart: the persisted gate is resumed by Start
		case <-tick.C:
		}
	}
}

func (s *Service) gateExpired(ctx context.Context, id string, j *Job, cur string) {
	switch {
	case sameVersion(cur, j.ToVersion):
		s.update(id, func(j *Job) { j.State, j.Step = StateRollingBack, "rollback" })
		s.emit("update.rolled_back", "error", "csd "+j.ToVersion+" failed its health gate; rolling back", map[string]any{"job_id": id})
		if err := s.cfg.Installer.Rollback(ctx, RollbackRequest{To: j.FromVersion, Reason: "health gate failed"}); err != nil {
			s.finish(id, StateFailed, "", "health gate failed and rollback request failed: "+err.Error())
			return
		}
		// On success the agent restarts the stack; Start (old version) records rolled_back.
		s.awaitRestart(ctx, id)
	case sameVersion(cur, j.FromVersion):
		s.emit("update.rolled_back", "error", "csd "+j.ToVersion+" did not become healthy; running "+cur, map[string]any{"job_id": id})
		s.finish(id, StateRolledBack, "activation did not take effect or was rolled back by the agent; running "+cur, "")
	default:
		s.finish(id, StateFailed, "", "health gate expired while running unexpected version "+cur)
	}
}

func (s *Service) commit(ctx context.Context, id, version string) {
	s.step(id, "commit", 95)
	var err error
	for attempt := range 3 {
		if err = s.cfg.Installer.Commit(ctx, version); err == nil {
			break
		}
		s.log.Warn("update: commit failed", "attempt", attempt+1, "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(s.cfg.GatePoll):
		}
	}
	if err != nil {
		s.fail(id, "commit", err)
		return
	}
	s.update(id, func(j *Job) {
		for i := range j.Targets {
			if j.Targets[i].Kind == bundle.KindCore && j.Targets[i].Status == "activated" {
				j.Targets[i].Status = "committed"
			}
		}
	})
	s.applyRotation(ctx, id)
	s.emit("update.committed", "info", "csd "+version+" committed", map[string]any{"job_id": id, "version": version})
	s.finish(id, StateSucceeded, "committed "+version, "")
}

// applyRotation hands announced key changes to the agent (best effort; logged on failure).
func (s *Service) applyRotation(ctx context.Context, id string) {
	j, err := s.Job(id)
	if err != nil || j.Rotation == nil {
		return
	}
	tu, ok := s.cfg.Installer.(TrustUpdater)
	if !ok {
		s.update(id, func(j *Job) { j.Message = "bundle announces a key rotation, but trust updates are not supported here" })
		return
	}
	if err := tu.UpdateTrust(ctx, *j.Rotation); err != nil {
		s.log.Warn("update: trust rotation failed", "err", err)
		s.update(id, func(j *Job) { j.Message = "trust rotation failed: " + err.Error() })
	}
}

// awaitRestart frees the job slot if the restart that completes a rollback never happens.
func (s *Service) awaitRestart(ctx context.Context, id string) {
	t := time.NewTimer(s.cfg.RollbackWait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return
	case <-t.C:
	}
	if j, err := s.Job(id); err == nil && j.State == StateRollingBack {
		s.finish(id, StateFailed, "", "rollback was requested but the stack was not restarted within "+s.cfg.RollbackWait.String()+"; check csd-agent and the recovery UI")
	}
}

// RollbackOptions confirm a manual rollback.
type RollbackOptions struct {
	Confirm bool   `json:"confirm"`
	To      string `json:"to,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

// Rollback switches back to the previous core release (§77) through the agent.
func (s *Service) Rollback(ctx context.Context, opt RollbackOptions) (*Job, error) {
	if !opt.Confirm {
		return nil, errf(contracts.ErrInvalid, "rollback requires confirm=true")
	}
	if s.cfg.Installer == nil {
		return nil, errf(contracts.ErrUnavailable, "system installer not available")
	}
	to := opt.To
	if to == "" {
		if st, err := s.cfg.Installer.State(ctx); err == nil {
			to = st.Previous
		}
	}
	j := &Job{Kind: KindRollback, Step: "rollback", FromVersion: s.cfg.Version(), ToVersion: to}
	if err := s.begin(j); err != nil {
		return nil, err
	}
	c := *j
	rctx := s.ctx()
	s.wg.Go(func() {
		reason := opt.Reason
		if reason == "" {
			reason = "manual rollback"
		}
		if err := s.cfg.Installer.Rollback(rctx, RollbackRequest{To: opt.To, Reason: reason}); err != nil {
			s.fail(j.ID, "rollback", err)
			return
		}
		s.emit("update.rolled_back", "notice", "manual rollback requested from "+j.FromVersion, map[string]any{"job_id": j.ID})
		s.update(j.ID, func(j *Job) {
			j.State, j.Progress, j.Message = StateRollingBack, 50, "rollback requested; the stack restarts"
		})
		// Start() of the restarted (old) version completes the job.
		s.awaitRestart(rctx, j.ID)
	})
	return &c, nil
}

// ---- OS packages ----

var debName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)

// MaxOSPackages bounds the names of one OS upgrade request (the agent's limit).
const MaxOSPackages = 200

// OSUpgradable lists upgradable OS packages from the host's current apt lists.
func (s *Service) OSUpgradable(ctx context.Context) ([]Package, error) {
	return s.OSUpgradableRefresh(ctx, false)
}

// OSUpgradableRefresh lists upgradable OS packages; refresh first updates the apt lists (only on
// explicit operator request: it contacts the configured mirrors).
func (s *Service) OSUpgradableRefresh(ctx context.Context, refresh bool) ([]Package, error) {
	if s.cfg.OS == nil {
		return nil, errf(contracts.ErrUnavailable, "OS package management not available")
	}
	if !refresh {
		return s.cfg.OS.Upgradable(ctx)
	}
	r, ok := s.cfg.OS.(OSPackagesRefresher)
	if !ok {
		return nil, errf(contracts.ErrUnavailable, "refreshing the package lists is not supported here")
	}
	return r.RefreshUpgradable(ctx)
}

// OSUpgradeOptions select packages; Confirm is mandatory.
type OSUpgradeOptions struct {
	Packages []string `json:"packages,omitempty"` // empty = all upgradable
	Confirm  bool     `json:"confirm"`
}

// OSUpgrade upgrades OS packages as a job, after a pre-update backup.
func (s *Service) OSUpgrade(ctx context.Context, opt OSUpgradeOptions) (*Job, error) {
	if s.cfg.OS == nil {
		return nil, errf(contracts.ErrUnavailable, "OS package management not available")
	}
	if !opt.Confirm {
		return nil, errf(contracts.ErrInvalid, "OS upgrades require confirm=true (list them first with GET os-packages)")
	}
	if len(opt.Packages) > MaxOSPackages {
		return nil, errf(contracts.ErrInvalid, "too many packages (at most %d)", MaxOSPackages)
	}
	for _, p := range opt.Packages {
		if !debName.MatchString(p) {
			return nil, errf(contracts.ErrInvalid, "invalid package name %q", p)
		}
	}
	if s.cfg.Backup == nil {
		return nil, errf(contracts.ErrUnavailable, "pre-update backup is not configured; refusing to update")
	}
	j := &Job{Kind: KindOSUpgrade, Step: "backup", FromVersion: s.cfg.Version(), Packages: opt.Packages}
	if err := s.begin(j); err != nil {
		return nil, err
	}
	c := *j
	rctx := s.ctx()
	s.wg.Go(func() {
		ref, err := s.cfg.Backup.CreatePreUpdate(rctx, "pre-os-upgrade")
		if err != nil {
			s.emit("update.backup_failed", "error", "pre-update backup failed: "+err.Error(), map[string]any{"job_id": j.ID})
			s.fail(j.ID, "backup", err)
			return
		}
		s.update(j.ID, func(j *Job) { j.BackupRef, j.Step, j.Progress = ref, "upgrade", 30 })
		res, err := s.cfg.OS.Upgrade(rctx, opt.Packages)
		if err != nil {
			s.fail(j.ID, "upgrade", err)
			return
		}
		s.update(j.ID, func(j *Job) { j.OSResult = &res })
		msg := fmt.Sprintf("%d packages upgraded", len(res.Upgraded))
		if res.RebootRequired {
			msg += "; a reboot is required"
		}
		s.emit("update.os_upgraded", "info", msg, map[string]any{"job_id": j.ID, "reboot_required": res.RebootRequired})
		s.finish(j.ID, StateSucceeded, msg, "")
	})
	return &c, nil
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path))
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
