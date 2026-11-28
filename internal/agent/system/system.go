// Package system implements the host agent's system endpoints (§53, §67,
// §76–§79, §81, §82): storage mounts (SMB/CIFS, NFS, USB/SSD block devices),
// core updates through the native installer, OS package upgrades, reboot and
// shutdown with a confirm token, timezone and time status, and systemd unit
// status/restart for the csd units.
//
// csd-agent runs sandboxed (ProtectSystem=strict, DevicePolicy=closed, its own
// mount namespace; see deploy/systemd/csd-agent.service). Everything that
// must change /usr, run apt or create a mount visible to other services is
// therefore executed by PID 1: transient units via systemd-run and mount
// units via systemd-mount. All commands go through sys.Runner and all file
// access through sys.FS / Tree, so tests run against the fakes in
// internal/agent/netsvc/sys/systest and temporary directories. See API.md.
package system

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os/exec"
	"path"
	"slices"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/bundle"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Authorization actions checked by Register. The host agent server maps the
// mTLS identity of the caller to the actions it may perform (IdentityActions).
const (
	ActionSystemRead   = "system.read"   // every GET under /agent/v1/system
	ActionSystemWrite  = "system.write"  // timezone, unit restart
	ActionUpdate       = "system.update" // stage, activate
	ActionRollback     = "system.rollback"
	ActionPackages     = "system.packages" // apt refresh and upgrade
	ActionPower        = "system.power"    // reboot, shutdown, cancel
	ActionStorageRead  = "storage.read"
	ActionStorageWrite = "storage.write"
)

// AllActions lists every action used by this package.
var AllActions = []string{
	ActionSystemRead, ActionSystemWrite, ActionUpdate, ActionRollback, ActionPackages,
	ActionPower, ActionStorageRead, ActionStorageWrite,
}

// IdentityActions is the static identity → action table: the app may do
// everything; the recovery UI only status (reads), rollback and power
// (ADR-016, requirements §82).
var IdentityActions = map[string][]string{
	"app":      AllActions,
	"recovery": {ActionSystemRead, ActionRollback, ActionPower},
}

// IdentityAuthorizer returns an Authorizer that resolves the caller identity
// with identity (e.g. server.PeerIdentity) and checks IdentityActions.
func IdentityAuthorizer(identity func(*http.Request) string) httpx.Authorizer {
	return httpx.AuthorizerFunc(func(r *http.Request, action string) error {
		id := ""
		if identity != nil {
			id = identity(r)
		}
		if id == "" {
			return contracts.Errf(contracts.ErrForbidden, "client identity required")
		}
		if slices.Contains(IdentityActions[id], action) {
			return nil
		}
		return contracts.Errf(contracts.ErrForbidden, "identity "+id+" may not perform "+action)
	})
}

// Config configures the system service. Zero values get the defaults of the
// native install layout (installer/install.sh, docs/02-interfaces.md §1).
type Config struct {
	// StateDir is the csd state root (default /var/lib/csd).
	StateDir string
	// LibDir holds the versioned releases (default /usr/lib/csd).
	LibDir string
	// Installer is the native installer (default /usr/local/sbin/csd-install).
	Installer string
	// CredDir receives the per-mount SMB credentials files (default
	// /run/csd/agent/mnt: the agent's RuntimeDirectory is the only writable
	// part of /run inside its sandbox).
	CredDir string
	// UploadDir is the only directory a signed bundle may be staged from
	// (default <StateDir>/updates/uploads, written by the app's update
	// service). The bundle is copied into a root-only directory before it is
	// verified, so later changes to the upload cannot affect what is installed.
	UploadDir string
	// TrustDir holds the minisign public keys trusted to sign bundles and
	// the revocation list (default /etc/csd/trusted-keys, root-owned).
	TrustDir string
	// Arch is the host platform matched against bundle targets (default
	// bundle.HostArch(), e.g. "linux/arm64").
	Arch string
	// Owner ("user:group") gets the root directory of a freshly mounted POSIX
	// filesystem (chown + chmod 0750). Empty disables.
	Owner string
	// OwnerUID/OwnerGID are passed as uid=/gid= to filesystems without POSIX
	// ownership (cifs, vfat, exfat). Zero disables.
	OwnerUID, OwnerGID int
	// JobPoll is the poll interval of transient-unit jobs (default 2s).
	JobPoll time.Duration
	// ConfirmTTL is the lifetime of a power confirm token (default 60s).
	ConfirmTTL time.Duration
	Log        *slog.Logger
}

// Deps are the OS seams. Nil fields get the real implementations.
type Deps struct {
	Runner sys.Runner
	FS     sys.FS
	// Tree is the streaming filesystem used for staging and appends.
	Tree  Tree
	Clock sys.Clock
	// LockHeld reports whether a dpkg/apt lock file is held by another
	// process (default: fcntl F_GETLK on Linux, never held elsewhere).
	LockHeld func(path string) (bool, error)
	// Rand supplies job ids and confirm tokens (default crypto/rand).
	Rand io.Reader
	// FreeBytes reports the free space of the filesystem holding a host
	// path (default statfs). An error skips the free-space check.
	FreeBytes func(path string) (int64, error)
	// LookPath finds a container runtime for images/load (default
	// exec.LookPath).
	LookPath func(name string) (string, error)
}

// Service owns the system endpoints.
type Service struct {
	cfg  Config
	deps Deps
	log  *slog.Logger

	jobs    *jobManager
	mounts  *mountManager
	power   *powerManager
	update  *updateState
	trustMu sync.Mutex // serialises trust-store rotations

	ctx       context.Context // canceled by Close
	cancel    context.CancelFunc
	bg        sync.WaitGroup // background mount restore
	startOnce sync.Once
}

// paths derived from Config.
func (s *Service) watchdogDir() string { return path.Join(s.cfg.StateDir, "watchdog") }
func (s *Service) mntRoot() string     { return path.Join(s.cfg.StateDir, "mnt") }

// Root-only update directories. They live below <state>/system (created by
// the agent and the installer as root:root 0700), never below
// <state>/updates, which the csd user owns and could rearrange.
func (s *Service) systemDir() string  { return path.Join(s.cfg.StateDir, "system") }
func (s *Service) stagedDir() string  { return path.Join(s.systemDir(), "staged") }
func (s *Service) bundlesDir() string { return path.Join(s.systemDir(), "bundles") }
func (s *Service) headersDir() string { return path.Join(s.systemDir(), "releases") }

// New builds the service. It does not change the system; call Start.
func New(cfg Config, d Deps) (*Service, error) {
	if cfg.StateDir == "" {
		cfg.StateDir = "/var/lib/csd"
	}
	if cfg.LibDir == "" {
		cfg.LibDir = "/usr/lib/csd"
	}
	if cfg.Installer == "" {
		cfg.Installer = "/usr/local/sbin/csd-install"
	}
	if cfg.CredDir == "" {
		cfg.CredDir = "/run/csd/agent/mnt"
	}
	if cfg.UploadDir == "" {
		cfg.UploadDir = path.Join(cfg.StateDir, "updates", "uploads")
	}
	if cfg.TrustDir == "" {
		cfg.TrustDir = bundle.DefaultTrustDir
	}
	if cfg.Arch == "" {
		cfg.Arch = bundle.HostArch()
	}
	if cfg.JobPoll <= 0 {
		cfg.JobPoll = 2 * time.Second
	}
	if cfg.ConfirmTTL <= 0 {
		cfg.ConfirmTTL = time.Minute
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	for _, p := range []string{cfg.StateDir, cfg.LibDir, cfg.Installer, cfg.CredDir, cfg.UploadDir, cfg.TrustDir} {
		if !path.IsAbs(p) || path.Clean(p) != p || p == "/" {
			return nil, errors.New("system: config path must be clean, absolute and not /: " + p)
		}
	}
	if cfg.Owner != "" && !ownerRE.MatchString(cfg.Owner) {
		return nil, errors.New("system: invalid owner " + cfg.Owner)
	}
	if d.Runner == nil {
		d.Runner = sys.ExecRunner{}
	}
	if d.FS == nil {
		d.FS = sys.OSFS{}
	}
	if d.Tree == nil {
		d.Tree = OSTree{}
	}
	if d.Clock == nil {
		d.Clock = sys.RealClock{}
	}
	if d.LockHeld == nil {
		d.LockHeld = lockHeld
	}
	if d.Rand == nil {
		d.Rand = rand.Reader
	}
	if d.FreeBytes == nil {
		d.FreeBytes = freeBytes
	}
	if d.LookPath == nil {
		d.LookPath = exec.LookPath
	}
	s := &Service{cfg: cfg, deps: d, log: cfg.Log.With("component", "system")}
	s.jobs = newJobManager(s, path.Join(cfg.StateDir, "system", "jobs.json"))
	store, err := persist.Open(d.FS, path.Join(cfg.StateDir, "system", "mounts.json"), d.Clock)
	if err != nil {
		return nil, err
	}
	s.mounts = &mountManager{s: s, store: store, state: map[string]string{}, lastErr: map[string]string{}}
	s.power = &powerManager{s: s, tokens: map[string]confirmToken{}}
	s.update = &updateState{}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	return s, nil
}

// StartReport summarizes Start.
type StartReport struct {
	ResumedJobs []string `json:"resumed_jobs,omitempty"`
	// RestoringMounts are restored in the background (state "restoring").
	RestoringMounts []string `json:"restoring_mounts,omitempty"`
	// PendingCommit is a version awaiting POST system/update/commit.
	PendingCommit string `json:"pending_commit,omitempty"`
}

// Start loads the job journal (resuming transient-unit jobs interrupted by an
// agent restart, e.g. the installer restarting csd-agent mid-upgrade), removes
// stale staging leftovers, re-arms a pending commit timer and starts restoring
// persistent mounts (§79). Start returns quickly: mounts are restored in the
// background, so an unreachable NAS never delays the serial path or the
// agent's systemd start timeout (doc 13 §6.2).
func (s *Service) Start(_ context.Context) (StartReport, error) {
	var rep StartReport
	s.startOnce.Do(func() {
		rep.ResumedJobs = s.jobs.load()
		s.cleanStagingTmp()
		rep.PendingCommit = s.loadUpdateState()
		for _, sp := range s.mounts.store.List(mountKind) {
			if sp.Persistent {
				s.mounts.setState(sp.ID, mountStateRestoring, "")
				rep.RestoringMounts = append(rep.RestoringMounts, sp.ID)
			}
		}
		s.bg.Add(1)
		go func(ids []string) {
			defer s.bg.Done()
			rec := &persist.Reconciler{Store: s.mounts.store, Restorers: map[string]persist.Restorer{mountKind: s.mounts}, Log: s.log}
			res, err := rec.Reconcile(s.ctx)
			for _, id := range ids {
				if st, _ := s.mounts.getState(id); st == mountStateRestoring {
					if msg := res.Failed[mountKind+"/"+id]; msg != "" {
						s.mounts.setState(id, mountStateError, msg)
					} else {
						s.mounts.setState(id, "", "")
					}
				}
			}
			s.log.Info("storage mounts restored", "restored", res.Restored, "removed", res.Removed, "failed", res.Failed, "err", err)
		}(rep.RestoringMounts)
	})
	return rep, nil
}

// waitRestore blocks until the background mount restore finished (tests).
func (s *Service) waitRestore() { s.bg.Wait() }

// Close stops job pollers and any scheduled power action. Transient units
// (installer, apt) keep running under systemd and are resumed by the next Start.
func (s *Service) Close() {
	s.cancel()
	s.bg.Wait()
	s.power.cancel()
	s.stopCommitTimer()
	s.jobs.close()
}

// Register mounts every endpoint (see API.md).
func (s *Service) Register(mux *http.ServeMux, az httpx.Authorizer) {
	s.registerStorage(mux, az)
	s.registerUpdate(mux, az)
	s.registerPackages(mux, az)
	s.registerPower(mux, az)
	s.registerTime(mux, az)
	s.registerUnits(mux, az)
	mux.HandleFunc("GET /agent/v1/system/jobs", httpx.Guard(az, ActionSystemRead, func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, map[string]any{"items": s.jobs.list()}, nil)
	}))
	getJob := httpx.Guard(az, ActionSystemRead, func(w http.ResponseWriter, r *http.Request) {
		j, err := s.jobs.get(r.Context(), r.PathValue("id"))
		httpx.Reply(w, j, err)
	})
	mux.HandleFunc("GET /agent/v1/system/jobs/{id}", getJob)
	mux.HandleFunc("GET /agent/v1/system/update/jobs/{id}", getJob) // alias
}

// newID returns n random bytes hex-encoded.
func (s *Service) newID(n int) string {
	b := make([]byte, n)
	if _, err := io.ReadFull(s.deps.Rand, b); err != nil {
		// crypto/rand does not fail on supported platforms; fall back to time.
		t := s.deps.Clock.Now().UnixNano()
		for i := range b {
			b[i] = byte(t >> (8 * (i % 8)))
		}
	}
	return hex.EncodeToString(b)
}

func invalid(msg string) error  { return contracts.Errf(contracts.ErrInvalid, msg) }
func conflict(msg string) error { return contracts.Errf(contracts.ErrConflict, msg) }
func notFound(msg string) error { return contracts.Errf(contracts.ErrNotFound, msg) }
func unavailable(msg string) error {
	return contracts.Errf(contracts.ErrUnavailable, msg)
}
