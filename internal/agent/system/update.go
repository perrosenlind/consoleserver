package system

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Installer layout (installer/install.sh resolve_source): a core bundle
// directory must contain these files.
var (
	bundleBinaries = []string{"csd-agent", "csd-broker", "csd-app", "csd-recovery", "csdctl"}
	bundleUnits    = []string{"csd.target", "csd-agent.service", "csd-broker.service", "csd-app.service", "csd-recovery.service", "csd-escalate@.service"}
)

// Staging bounds.
const (
	MaxStageFiles = 512
	MaxStageBytes = 1 << 30 // 1 GiB
	maxStageDepth = 8
	stagedMeta    = "STAGED.json"
)

// Health timeout bounds of activate (seconds passed to --health-timeout).
const (
	DefaultHealthTimeout = 180 * time.Second
	MinHealthTimeout     = 30 * time.Second
	MaxHealthTimeout     = 30 * time.Minute
)

var (
	versionRE  = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	nameRE     = regexp.MustCompile(`^[A-Za-z0-9@._+-]{1,128}$`)
	sha256RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reserved   = []string{"current", "previous", "recovery"}
	errStopped = errors.New("staging canceled")
)

// ValidVersion applies the installer's sanitize_version rules: 1-64 of
// [A-Za-z0-9._+-], not current/previous/recovery, no leading dot.
func ValidVersion(v string) bool {
	return versionRE.MatchString(v) && !strings.HasPrefix(v, ".") && !slices.Contains(reserved, v)
}

// StageRequest stages a verified, extracted core bundle.
type StageRequest struct {
	// Path is the extracted bundle directory (layout of a release tarball:
	// bin/, deploy/systemd/, scripts/, optional installer/, VERSION, ARCH).
	Path    string `json:"path"`
	Version string `json:"version"`
	// Files optionally maps every bundle-relative file path to its expected
	// SHA-256 (hex). When given, the staged copy must match it exactly.
	Files map[string]string `json:"files,omitempty"`
}

// StageResult is the result of a stage job.
type StageResult struct {
	Version  string            `json:"version"`
	Path     string            `json:"path"`
	Files    map[string]string `json:"files"` // relative path -> sha256
	Bytes    int64             `json:"bytes"`
	StagedAt time.Time         `json:"staged_at"`
	Source   string            `json:"source"`
}

// ActivateRequest activates a staged version through the installer.
type ActivateRequest struct {
	Version       string             `json:"version"`
	HealthTimeout contracts.Duration `json:"health_timeout,omitempty"`
	Force         bool               `json:"force,omitempty"` // ignore a live installer maintenance flag
	// CommitTimeout, when set, arms an agent-side auto-rollback: after the
	// installer succeeded, POST system/update/commit must arrive within it.
	CommitTimeout contracts.Duration `json:"commit_timeout,omitempty"`
	// BreakingSchema and BackupRef are accepted for the app's update service
	// (ADR-025) and recorded in the job params. The installer's --rollback
	// already restores the pre-upgrade backup it recorded itself.
	BreakingSchema bool   `json:"breaking_schema,omitempty"`
	BackupRef      string `json:"backup_ref,omitempty"`
}

// RollbackRequest rolls back to the previous version.
type RollbackRequest struct {
	// To, when set, must equal the current previous version.
	To     string `json:"to,omitempty"`
	Reason string `json:"reason,omitempty"`
	Force  bool   `json:"force,omitempty"`
}

// Versions describes installed, current, previous and staged releases.
type Versions struct {
	Current   string   `json:"current"`
	Previous  string   `json:"previous,omitempty"`
	Installed []string `json:"installed"`
	Staged    []string `json:"staged"`
	Recovery  string   `json:"recovery,omitempty"` // version of the known-good csd-recovery copy
}

// UpdateResult is the result of an activate/rollback job.
type UpdateResult struct {
	Current  string `json:"current"`
	Previous string `json:"previous,omitempty"`
}

// inRoots reports whether p is strictly inside one of roots.
func inRoots(p string, roots []string) bool {
	for _, r := range roots {
		if strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return false
}

func (s *Service) stagedPath(v string) string { return path.Join(s.stagedDir(), v) }

func (s *Service) validateStage(req StageRequest) error {
	if !ValidVersion(req.Version) {
		return invalid("invalid version (1-64 of [A-Za-z0-9._+-], not current/previous/recovery)")
	}
	if req.Path == "" || !path.IsAbs(req.Path) || path.Clean(req.Path) != req.Path {
		return invalid("path must be a clean absolute path")
	}
	if !inRoots(req.Path, s.cfg.StageSourceRoots) {
		return invalid("path must be inside " + strings.Join(s.cfg.StageSourceRoots, " or "))
	}
	if inRoots(req.Path, []string{s.stagedDir()}) || req.Path == s.stagedDir() {
		return invalid("path must not be inside the staged directory")
	}
	if len(req.Files) > MaxStageFiles {
		return invalid("too many files")
	}
	for p, h := range req.Files {
		if !validRel(p) || !sha256RE.MatchString(h) {
			return invalid("files: invalid entry " + strconv.Quote(p))
		}
	}
	return nil
}

func validRel(p string) bool {
	if p == "" || path.IsAbs(p) || path.Clean(p) != p || strings.HasPrefix(p, "../") || p == ".." {
		return false
	}
	for _, c := range strings.Split(p, "/") {
		if !nameRE.MatchString(c) || c == "." || c == ".." {
			return false
		}
	}
	return true
}

// Stage validates the request and starts a stage job.
func (s *Service) Stage(req StageRequest) (*Job, error) {
	if err := s.validateStage(req); err != nil {
		return nil, err
	}
	if err := s.realDir(req.Path); err != nil {
		return nil, err
	}
	return s.jobs.startFunc(KindStage, map[string]string{"version": req.Version, "path": req.Path}, func(ctx context.Context, progress func(string)) (any, error) {
		return s.stage(ctx, req, progress)
	})
}

// realDir checks that every component of p below its source root is a real
// directory (no symlinks): the staging roots are writable by the csd user.
func (s *Service) realDir(p string) error {
	for _, r := range s.cfg.StageSourceRoots {
		if !strings.HasPrefix(p, r+"/") {
			continue
		}
		cur := r
		for _, c := range strings.Split(strings.TrimPrefix(p, r+"/"), "/") {
			cur = path.Join(cur, c)
			fi, err := s.deps.Tree.Lstat(cur)
			if err != nil || !fi.IsDir || fi.Mode&os.ModeSymlink != 0 {
				return invalid("path is not a directory (symlinks are not followed): " + cur)
			}
		}
		return nil
	}
	return invalid("path must be inside a staging root")
}

type stageEntry struct {
	rel  string
	dir  bool
	mode os.FileMode
	size int64
}

// walk lists the bundle (regular files and directories only).
func (s *Service) walk(root string) ([]stageEntry, error) {
	var out []stageEntry
	var total int64
	var rec func(rel string, depth int) error
	rec = func(rel string, depth int) error {
		if depth > maxStageDepth {
			return invalid("bundle nesting too deep")
		}
		names, err := s.deps.Tree.ReadDir(path.Join(root, rel))
		if err != nil {
			return err
		}
		for _, n := range names {
			r := path.Join(rel, n)
			if !nameRE.MatchString(n) {
				return invalid("bundle contains an unsupported file name " + strconv.Quote(r))
			}
			fi, err := s.deps.Tree.Lstat(path.Join(root, r))
			if err != nil {
				return err
			}
			switch {
			case fi.IsDir:
				out = append(out, stageEntry{rel: r, dir: true})
				if err := rec(r, depth+1); err != nil {
					return err
				}
			case fi.Mode.IsRegular():
				total += fi.Size
				out = append(out, stageEntry{rel: r, mode: fi.Mode.Perm(), size: fi.Size})
			default:
				return invalid("bundle contains a symlink or special file: " + r)
			}
			if len(out) > MaxStageFiles {
				return invalid("bundle has too many files")
			}
			if total > MaxStageBytes {
				return invalid("bundle is too large")
			}
		}
		return nil
	}
	if err := rec("", 0); err != nil {
		return nil, err
	}
	return out, nil
}

// checkLayout verifies the files the installer requires.
func checkLayout(entries []stageEntry) error {
	have := map[string]bool{}
	for _, e := range entries {
		if !e.dir {
			have[e.rel] = true
		}
	}
	var missing []string
	for _, b := range bundleBinaries {
		if !have["bin/"+b] {
			missing = append(missing, "bin/"+b)
		}
	}
	for _, u := range bundleUnits {
		if !have["deploy/systemd/"+u] {
			missing = append(missing, "deploy/systemd/"+u)
		}
	}
	if !have["scripts/csd-escalate.sh"] {
		missing = append(missing, "scripts/csd-escalate.sh")
	}
	if len(missing) > 0 {
		return invalid("bundle is missing " + strings.Join(missing, ", "))
	}
	return nil
}

func (s *Service) copyFile(ctx context.Context, src, dst string, perm os.FileMode) (string, int64, error) {
	in, err := s.deps.Tree.Open(src)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()
	out, err := s.deps.Tree.Create(dst, perm)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), &ctxReader{ctx: ctx, r: io.LimitReader(in, MaxStageBytes+1)})
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", n, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, errStopped
	}
	return c.r.Read(p)
}

func (s *Service) readSmall(p string) (string, error) {
	f, err := s.deps.Tree.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	return string(b), err
}

func (s *Service) stage(ctx context.Context, req StageRequest, progress func(string)) (any, error) {
	progress("scanning bundle")
	entries, err := s.walk(req.Path)
	if err != nil {
		return nil, err
	}
	if err := checkLayout(entries); err != nil {
		return nil, err
	}
	tree := s.deps.Tree
	if err := tree.MkdirAll(s.stagedDir(), 0o700); err != nil {
		return nil, err
	}
	tmp := path.Join(s.stagedDir(), ".tmp-"+req.Version+"-"+s.newID(4))
	ok := false
	defer func() {
		if !ok {
			_ = tree.RemoveAll(tmp)
		}
	}()
	if err := tree.MkdirAll(tmp, 0o700); err != nil {
		return nil, err
	}
	res := StageResult{Version: req.Version, Files: map[string]string{}, Source: req.Path}
	for i, e := range entries {
		dst := path.Join(tmp, e.rel)
		if e.dir {
			if err := tree.MkdirAll(dst, 0o755); err != nil {
				return nil, err
			}
			continue
		}
		progress("copying " + strconv.Itoa(i+1) + "/" + strconv.Itoa(len(entries)) + ": " + e.rel)
		perm := os.FileMode(0o644)
		if e.mode&0o111 != 0 || strings.HasPrefix(e.rel, "bin/") {
			perm = 0o755
		}
		sum, n, err := s.copyFile(ctx, path.Join(req.Path, e.rel), dst, perm)
		if err != nil {
			return nil, err
		}
		res.Files[e.rel] = sum
		res.Bytes += n
	}
	if req.Files != nil {
		for p, want := range req.Files {
			if got, ok := res.Files[p]; !ok {
				return nil, invalid("files: " + p + " is not in the bundle")
			} else if got != want {
				return nil, invalid("sha256 mismatch for " + p)
			}
		}
		for p := range res.Files {
			if _, ok := req.Files[p]; !ok {
				return nil, invalid("bundle contains unlisted file " + p)
			}
		}
	}
	if _, ok := res.Files["VERSION"]; ok {
		v, err := s.readSmall(path.Join(tmp, "VERSION"))
		if err != nil {
			return nil, err
		}
		if first, _, _ := strings.Cut(v, "\n"); strings.TrimSpace(first) != req.Version {
			return nil, invalid("bundle VERSION " + strconv.Quote(strings.TrimSpace(first)) + " does not match " + req.Version)
		}
	}
	res.StagedAt = s.deps.Clock.Now()
	res.Path = s.stagedPath(req.Version)
	meta, _ := json.MarshalIndent(res, "", "  ")
	w, err := tree.Create(path.Join(tmp, stagedMeta), 0o600)
	if err != nil {
		return nil, err
	}
	_, err = w.Write(append(meta, '\n'))
	if cerr := w.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	progress("activating staged copy")
	// Retain at most one staged release (doc 13 §1).
	names, _ := tree.ReadDir(s.stagedDir())
	for _, n := range names {
		if !strings.HasPrefix(n, ".") {
			if err := tree.RemoveAll(path.Join(s.stagedDir(), n)); err != nil {
				return nil, err
			}
		}
	}
	if err := tree.Rename(tmp, res.Path); err != nil {
		return nil, err
	}
	ok = true
	return res, nil
}

// cleanStagingTmp removes partial staging directories left by a crash.
func (s *Service) cleanStagingTmp() {
	names, err := s.deps.Tree.ReadDir(s.stagedDir())
	if err != nil {
		return
	}
	for _, n := range names {
		if strings.HasPrefix(n, ".tmp-") {
			_ = s.deps.Tree.RemoveAll(path.Join(s.stagedDir(), n))
		}
	}
}

// staged returns the staged versions (with a complete STAGED.json).
func (s *Service) staged() []string {
	names, err := s.deps.Tree.ReadDir(s.stagedDir())
	if err != nil {
		return []string{}
	}
	out := []string{}
	for _, n := range names {
		if strings.HasPrefix(n, ".") {
			continue
		}
		if _, err := s.deps.Tree.Lstat(path.Join(s.stagedDir(), n, stagedMeta)); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func (s *Service) linkTarget(name string) string {
	t, err := s.deps.FS.Readlink(path.Join(s.cfg.LibDir, name))
	if err != nil {
		return ""
	}
	return path.Base(strings.TrimSuffix(t, "/"))
}

// GetVersions reads /usr/lib/csd.
func (s *Service) GetVersions() (Versions, error) {
	v := Versions{Installed: []string{}, Staged: s.staged()}
	names, err := s.deps.FS.ReadDir(s.cfg.LibDir)
	if err != nil && !sys.IsNotExist(err) {
		return v, err
	}
	for _, n := range names {
		if slices.Contains(reserved, n) || strings.HasPrefix(n, ".") || strings.Contains(n, ".tmp.") {
			continue
		}
		if fi, err := s.deps.FS.Stat(path.Join(s.cfg.LibDir, n)); err == nil && fi.IsDir {
			v.Installed = append(v.Installed, n)
		}
	}
	v.Current, v.Previous = s.linkTarget("current"), s.linkTarget("previous")
	if b, err := s.deps.FS.ReadFile(path.Join(s.cfg.LibDir, "recovery", "VERSION")); err == nil {
		v.Recovery = strings.TrimSpace(string(b))
	}
	return v, nil
}

// maintenance reports a live installer maintenance flag ("<pid> <boot_id>",
// honoured only while that pid is alive in the current boot, exactly like
// scripts/csd-escalate.sh maintenance_active).
func (s *Service) maintenance() (bool, string) {
	b, err := s.deps.FS.ReadFile(path.Join(s.watchdogDir(), "maintenance"))
	if err != nil {
		return false, ""
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return false, ""
	}
	if _, err := strconv.Atoi(f[0]); err != nil {
		return false, ""
	}
	if f[1] != s.bootID() {
		return false, ""
	}
	if _, err := s.deps.FS.Stat("/proc/" + f[0]); err != nil {
		return false, ""
	}
	return true, f[0]
}

func (s *Service) bootID() string {
	b, err := s.deps.FS.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(b))
}

func (s *Service) checkMaintenance(force bool) error {
	if force {
		return nil
	}
	if on, pid := s.maintenance(); on {
		return &contracts.Error{Code: contracts.ErrConflict, Message: "the installer is running (maintenance flag set)",
			Details: map[string]any{"active": []string{"installer pid " + pid}}}
	}
	return nil
}

func healthSeconds(d contracts.Duration) (int, error) {
	t := time.Duration(d)
	if t == 0 {
		t = DefaultHealthTimeout
	}
	if t < MinHealthTimeout || t > MaxHealthTimeout {
		return 0, invalid("health_timeout must be between " + MinHealthTimeout.String() + " and " + MaxHealthTimeout.String())
	}
	return int(t / time.Second), nil
}

// Activate starts `csd-install --upgrade --from <staged>` as a transient unit
// (outside the agent's cgroup: the installer restarts csd-agent).
func (s *Service) Activate(ctx context.Context, req ActivateRequest) (*Job, error) {
	if !ValidVersion(req.Version) {
		return nil, invalid("invalid version")
	}
	secs, err := healthSeconds(req.HealthTimeout)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(s.staged(), req.Version) {
		return nil, notFound("version " + req.Version + " is not staged")
	}
	commit, err := commitSeconds(req.CommitTimeout)
	if err != nil {
		return nil, err
	}
	if len(req.BackupRef) > 512 {
		return nil, invalid("backup_ref is too long")
	}
	if err := s.checkMaintenance(req.Force); err != nil {
		return nil, err
	}
	params := map[string]string{"version": req.Version}
	if commit > 0 {
		params["commit_timeout"] = strconv.Itoa(commit)
	}
	if req.BreakingSchema {
		params["breaking_schema"] = "true"
	}
	if req.BackupRef != "" {
		params["backup_ref"] = req.BackupRef
	}
	id := s.newID(4)
	u := unitSpec{
		Unit:        "csd-update-" + id + ".service",
		Description: "csd upgrade to " + req.Version,
		Argv: []string{s.cfg.Installer, "--upgrade", "--from", s.stagedPath(req.Version),
			"--version-label", req.Version, "--health-timeout", strconv.Itoa(secs)},
		// installer: backup + restart + health wait + possible rollback + health wait
		MaxDuration: 2*time.Duration(secs)*time.Second + 30*time.Minute,
		OnDone:      s.updateDone,
	}
	return s.jobs.startUnit(ctx, KindActivate, params, u)
}

// Rollback starts `csd-install --rollback` as a transient unit. An explicit
// rollback supersedes a pending commit.
func (s *Service) Rollback(ctx context.Context, req RollbackRequest) (*Job, error) {
	j, err := s.startRollback(ctx, req, req.Force)
	if err == nil {
		s.clearPending()
	}
	return j, err
}

func (s *Service) startRollback(ctx context.Context, req RollbackRequest, force bool) (*Job, error) {
	if len(req.Reason) > MaxReasonLen {
		return nil, invalid("reason is too long")
	}
	v, err := s.GetVersions()
	if err != nil {
		return nil, err
	}
	if v.Previous == "" {
		return nil, conflict("no previous version to roll back to")
	}
	if req.To != "" && req.To != v.Previous {
		return nil, invalid("only the previous version (" + v.Previous + ") can be rolled back to")
	}
	if err := s.checkMaintenance(force); err != nil {
		return nil, err
	}
	u := unitSpec{
		Unit:        "csd-rollback-" + s.newID(4) + ".service",
		Description: "csd rollback to " + v.Previous,
		Argv:        []string{s.cfg.Installer, "--rollback"},
		MaxDuration: time.Hour,
		OnDone:      s.updateDone,
	}
	params := map[string]string{"from": v.Current, "to": v.Previous}
	if req.Reason != "" {
		params["reason"] = stripControl(req.Reason)
	}
	j, err := s.jobs.startUnit(ctx, KindRollback, params, u)
	if err == nil && j.State == JobFailed {
		return j, j.Error
	}
	return j, err
}

// updateDone reports the versions after an installer run, removes the staged
// copy once it is current and opens the commit window if one was requested.
func (s *Service) updateDone(_ context.Context, j *Job, ok bool) (any, error) {
	v, _ := s.GetVersions()
	if ok && j.Kind == KindActivate {
		want := j.Params["version"]
		if want != "" && v.Current != want && !strings.HasPrefix(v.Current, want+"+") {
			return UpdateResult{Current: v.Current, Previous: v.Previous}, contracts.Errf(contracts.ErrInternal, "installer succeeded but current is "+v.Current)
		}
		if want != "" {
			_ = s.deps.Tree.RemoveAll(s.stagedPath(want))
			if d := commitTimeoutParam(j); d > 0 {
				s.expectCommit(v.Current, d)
			}
		}
	}
	return UpdateResult{Current: v.Current, Previous: v.Previous}, nil
}

func (s *Service) registerUpdate(mux *http.ServeMux, az httpx.Authorizer) {
	mux.HandleFunc("POST /agent/v1/system/update/stage", httpx.Guard(az, ActionUpdate, func(w http.ResponseWriter, r *http.Request) {
		var req StageRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		j, err := s.Stage(req)
		replyJob(w, j, err)
	}))
	mux.HandleFunc("POST /agent/v1/system/update/activate", httpx.Guard(az, ActionUpdate, func(w http.ResponseWriter, r *http.Request) {
		var req ActivateRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		j, err := s.Activate(r.Context(), req)
		replyJob(w, j, err)
	}))
	mux.HandleFunc("POST /agent/v1/system/update/rollback", httpx.Guard(az, ActionRollback, func(w http.ResponseWriter, r *http.Request) {
		var req RollbackRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		j, err := s.Rollback(r.Context(), req)
		replyJob(w, j, err)
	}))
	s.registerCommit(mux, az)
	versions := httpx.Guard(az, ActionSystemRead, func(w http.ResponseWriter, r *http.Request) {
		v, err := s.GetVersions()
		httpx.Reply(w, v, err)
	})
	mux.HandleFunc("GET /agent/v1/system/update/versions", versions) // alias
	mux.HandleFunc("GET /agent/v1/system/versions", httpx.Guard(az, ActionSystemRead, func(w http.ResponseWriter, r *http.Request) {
		v, err := s.GetVersions()
		httpx.Reply(w, v, err)
	}))
}

// replyJob writes 202 {operation_id, job} or the error.
func replyJob(w http.ResponseWriter, j *Job, err error) {
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, map[string]any{"operation_id": j.ID, "job": j})
}
