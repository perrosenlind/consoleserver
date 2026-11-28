// Package update is the app's update service (requirements §77, §78; docs/13-update-recovery.md).
//
// Sources are an uploaded offline bundle (internal/bundle format) or, only when explicitly
// configured, an online channel URL that is contacted solely on an explicit operator request
// (offline-first: nothing is ever polled automatically). Every bundle is verified (signature,
// manifest, payload digests) before anything is installed, a pre-update backup is mandatory, and
// at most one update job runs at a time.
//
// Target handling:
//   - core: staged and activated through the host agent (SystemInstaller), followed by a
//     health-gated commit; when the gate fails the agent is asked to roll back. The gate survives the
//     app restart that activation causes because the job is persisted in the state dir.
//   - vendor-profiles: extracted into VendorDir/releases/<version>, the VendorDir/current symlink is
//     switched and the vendor store reloaded; a failed reload switches back.
//   - plugins: handed to the plugin manager (PluginInstaller), which applies its own signature and
//     capability-approval rules.
//   - images: loaded by the host agent straight from the uploaded bundle (BundleImageLoader, i.e.
//     AgentInstaller.LoadImageFromBundle), which verifies the bundle itself. Without a loader, or when
//     the host has no container runtime (agent 501), the verified OCI archive is copied to
//     StateDir/images and the job reports the `docker load` / `podman load` command to run. The app
//     never asks the agent to load an archive path it extracted itself.
//
// OS package upgrades go through the agent (OSPackages) and require an explicit confirmation.
// See API.md for the REST API and AGENT_API.md for what the host agent must implement.
package update

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/bundle"
)

// SystemInstaller installs core releases. It is implemented by an adapter over the host agent API
// (AGENT_API.md). All methods must be idempotent.
type SystemInstaller interface {
	// Stage asks the agent to verify the bundle itself and unpack the core target into the versioned
	// install dir (native: /usr/lib/csd/<version>). It returns the staged path.
	Stage(ctx context.Context, req StageRequest) (StageResult, error)
	// Activate switches current -> version and restarts the stack. The agent keeps its own
	// auto-rollback timer of req.HealthTimeout in case the app never comes back to commit.
	Activate(ctx context.Context, req ActivateRequest) error
	// Commit marks version as known-good (cancels the agent's rollback timer, prunes old releases).
	Commit(ctx context.Context, version string) error
	// Rollback switches current back to previous (or req.To) and restarts the stack.
	Rollback(ctx context.Context, req RollbackRequest) error
	// State reports current/previous/pending versions.
	State(ctx context.Context) (InstallState, error)
}

// TrustUpdater is optionally implemented by a SystemInstaller: the agent persists key rotation
// (successor keys / revocations announced by a verified, committed bundle) in the root-owned
// trust directory.
type TrustUpdater interface {
	UpdateTrust(ctx context.Context, req TrustRequest) error
}

// StageRequest identifies the core target inside an uploaded bundle.
type StageRequest struct {
	BundlePath string        `json:"bundle_path"` // absolute path of the uploaded bundle file
	Target     bundle.Target `json:"target"`      // the core target (path, sha256, size, arch)
	Version    string        `json:"version"`
	BundleID   string        `json:"bundle_id,omitempty"`
}

// StageResult is the agent's answer to Stage.
type StageResult struct {
	Path    string `json:"path"` // e.g. /usr/lib/csd/1.5.0
	Version string `json:"version"`
}

// ActivateRequest starts activation of a staged version.
type ActivateRequest struct {
	Version        string        `json:"version"`
	HealthTimeout  time.Duration `json:"-"`
	HealthTimeoutS string        `json:"health_timeout"` // Go duration string, e.g. "180s"
	BreakingSchema bool          `json:"breaking_schema,omitempty"`
	BackupRef      string        `json:"backup_ref,omitempty"` // pre-update backup to restore on rollback when breaking_schema
}

// RollbackRequest asks for a rollback. To "" means "previous".
type RollbackRequest struct {
	To     string `json:"to,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// InstallState mirrors GET /agent/v1/system/update/state.
type InstallState struct {
	Current  string `json:"current"`
	Previous string `json:"previous,omitempty"`
	Pending  string `json:"pending,omitempty"`
	State    string `json:"state,omitempty"`
}

// TrustRequest carries a key rotation in minisign text form.
type TrustRequest struct {
	AddKeys    []string `json:"add_keys,omitempty"`    // base64 minisign public key lines
	RevokeKeys []string `json:"revoke_keys,omitempty"` // key ids
}

// BackupCreator creates the mandatory pre-update backup (§77). Implemented over the backup
// service (configuration archive + consistent DB copy, ADR-025).
type BackupCreator interface {
	// CreatePreUpdate returns an opaque reference (usually a file path) to the backup.
	CreatePreUpdate(ctx context.Context, label string) (string, error)
}

// BackupFunc adapts a function to BackupCreator.
type BackupFunc func(ctx context.Context, label string) (string, error)

// CreatePreUpdate implements BackupCreator.
func (f BackupFunc) CreatePreUpdate(ctx context.Context, label string) (string, error) {
	return f(ctx, label)
}

// ExportBackup returns a BackupCreator that streams export (e.g. a closure over
// backup.Service.Export without secrets, or one that also runs `VACUUM INTO`) into
// dir/<label>-<UTC timestamp>.<ext> (mode 0600, written via a temp file) and returns that path.
func ExportBackup(dir, ext string, export func(ctx context.Context, w io.Writer) error) BackupCreator {
	return BackupFunc(func(ctx context.Context, label string) (string, error) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
		name := filepath.Join(dir, label+"-"+time.Now().UTC().Format("20060102T150405Z")+"."+strings.TrimPrefix(ext, "."))
		tmp, err := os.CreateTemp(dir, ".backup-*")
		if err != nil {
			return "", err
		}
		defer os.Remove(tmp.Name())
		if err := tmp.Chmod(0o600); err != nil {
			tmp.Close()
			return "", err
		}
		if err := export(ctx, tmp); err != nil {
			tmp.Close()
			return "", err
		}
		if err := tmp.Sync(); err != nil {
			tmp.Close()
			return "", err
		}
		if err := tmp.Close(); err != nil {
			return "", err
		}
		return name, os.Rename(tmp.Name(), name)
	})
}

// PluginInstaller installs or updates a plugin package (plugin.Manager: Install for new ids,
// Update for installed ones). The returned note is shown in the job (e.g. "awaiting approval").
type PluginInstaller interface {
	InstallPackage(ctx context.Context, id string, r io.Reader) (note string, err error)
}

// BundleImageLoader loads the images target targetPath of the uploaded bundle at bundlePath
// (container profile). It is implemented by AgentInstaller: the agent re-verifies the bundle and
// loads only what it verified. It returns an error wrapping ErrNoImageRuntime when the host has no
// container runtime; the service then stages the archive for a manual load instead.
type BundleImageLoader interface {
	LoadImageFromBundle(ctx context.Context, bundlePath, targetPath string) error
}

// OSPackages lists and upgrades Debian packages through the agent (§77).
type OSPackages interface {
	// Upgradable lists what would be upgraded from the host's current apt lists (no network).
	Upgradable(ctx context.Context) ([]Package, error)
	// Upgrade upgrades the given packages (empty = all upgradable) and blocks until done. A held
	// dpkg/apt lock or a live installer maintenance flag is a conflict error.
	Upgrade(ctx context.Context, packages []string) (OSUpgradeResult, error)
}

// OSPackagesRefresher is optionally implemented by an OSPackages: refresh the apt lists
// (`apt-get update`, needs network or a local mirror) before listing.
type OSPackagesRefresher interface {
	RefreshUpgradable(ctx context.Context) ([]Package, error)
}

// Package is one upgradable Debian package.
type Package struct {
	Name      string `json:"name"`
	Current   string `json:"current"`
	Candidate string `json:"candidate"`
	Security  bool   `json:"security,omitempty"`
	Suite     string `json:"suite,omitempty"` // e.g. stable-security
	Arch      string `json:"arch,omitempty"`
}

// OSUpgradeResult reports an OS upgrade.
type OSUpgradeResult struct {
	Upgraded       []string `json:"upgraded"`
	RebootRequired bool     `json:"reboot_required"`
	RebootPackages []string `json:"reboot_packages,omitempty"` // packages that asked for the reboot
	Log            string   `json:"log,omitempty"`             // bounded tail of the apt output
}

// HealthFunc reports stack health for the post-activation gate (nil = healthy).
type HealthFunc func(ctx context.Context) error

// Job kinds and states.
const (
	KindApply     = "apply"
	KindRollback  = "rollback"
	KindOSUpgrade = "os-upgrade"
	KindDownload  = "download"

	StateRunning     = "running"
	StateHealthGate  = "health_gate"
	StateRollingBack = "rolling_back"
	StateSucceeded   = "succeeded"
	StateFailed      = "failed"
	StateRolledBack  = "rolled_back"
)

// Job is one update operation with progress.
type Job struct {
	ID          string           `json:"id"`
	Kind        string           `json:"kind"`
	State       string           `json:"state"`
	Step        string           `json:"step"`
	Progress    int              `json:"progress"` // 0..100
	Message     string           `json:"message,omitempty"`
	Error       string           `json:"error,omitempty"`
	BundleID    string           `json:"bundle_id,omitempty"`
	UploadID    string           `json:"upload_id,omitempty"`
	FromVersion string           `json:"from_version,omitempty"`
	ToVersion   string           `json:"to_version,omitempty"`
	BackupRef   string           `json:"backup_ref,omitempty"`
	Targets     []TargetResult   `json:"targets,omitempty"`
	Packages    []string         `json:"packages,omitempty"`
	OSResult    *OSUpgradeResult `json:"os_result,omitempty"`
	StartedAt   time.Time        `json:"started_at"`
	UpdatedAt   time.Time        `json:"updated_at"`
	FinishedAt  *time.Time       `json:"finished_at,omitempty"`
	// Health gate (core): absolute deadline and stability window, persisted across the restart.
	GateDeadline *time.Time `json:"gate_deadline,omitempty"`
	GateStable   string     `json:"gate_stable,omitempty"`
	// Rotation to apply after a successful commit.
	Rotation *TrustRequest `json:"rotation,omitempty"`
}

// Done reports whether the job reached a final state.
func (j *Job) Done() bool {
	return j.State == StateSucceeded || j.State == StateFailed || j.State == StateRolledBack
}

// TargetResult records what happened to one bundle target.
type TargetResult struct {
	Kind    string `json:"kind"`
	ID      string `json:"id,omitempty"`
	Version string `json:"version"`
	Arch    string `json:"arch,omitempty"`
	Status  string `json:"status"` // pending, skipped, installed, staged, activated, committed, failed
	Note    string `json:"note,omitempty"`
}

// Upload is a verified bundle waiting to be applied.
type Upload struct {
	ID         string           `json:"id"`
	Path       string           `json:"-"`
	Size       int64            `json:"size"`
	Source     string           `json:"source"` // upload | online
	UploadedAt time.Time        `json:"uploaded_at"`
	KeyID      string           `json:"key_id"`
	Manifest   *bundle.Manifest `json:"manifest"`
	Plan       []TargetResult   `json:"plan"` // what applying would do on this host
}
