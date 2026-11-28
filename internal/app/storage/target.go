package storage

import (
	"context"
	"path"
	"regexp"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Kind is the type of storage target.
type Kind string

const (
	KindLocal Kind = "local" // local SD card / root filesystem, no mount needed
	KindUSB   Kind = "usb"   // removable USB mass storage
	KindSSD   Kind = "ssd"   // external SSD
	KindSMB   Kind = "smb"   // SMB/CIFS network share
	KindNFS   Kind = "nfs"   // NFS export
)

// Valid reports whether k is a known target kind.
func (k Kind) Valid() bool {
	switch k {
	case KindLocal, KindUSB, KindSSD, KindSMB, KindNFS:
		return true
	}
	return false
}

// Target is a configured storage location.
type Target struct {
	ID         string `json:"id"`
	Name       string `json:"name,omitempty"`
	Kind       Kind   `json:"kind"`
	MountPoint string `json:"mount_point"` // absolute directory; for local the data directory
	// Source is what gets mounted: "/dev/sda1", "UUID=...", "LABEL=..." for
	// usb/ssd; "//192.0.2.20/share" for smb; "192.0.2.21:/export" for nfs.
	Source        string   `json:"source,omitempty"`
	Options       []string `json:"options,omitempty"`        // mount options, e.g. "noatime"
	CredentialRef string   `json:"credential_ref,omitempty"` // secrets vault id (smb only)
	ReadOnly      bool     `json:"read_only,omitempty"`
}

var (
	idRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	devRe    = regexp.MustCompile(`^(/dev/[A-Za-z0-9/_.-]+|UUID=[A-Fa-f0-9-]+|LABEL=[A-Za-z0-9_.-]+|PARTUUID=[A-Fa-f0-9-]+)$`)
	smbRe    = regexp.MustCompile(`^//[A-Za-z0-9.:\[\]-]+/[^\s/][^\s]*$`)
	nfsRe    = regexp.MustCompile(`^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):/[^\s]*$`)
	optionRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+(=[A-Za-z0-9_.:/@-]*)?$`)
)

// secretOptions are mount options that must never be stored in config;
// credentials go through CredentialRef.
var secretOptions = []string{"password", "pass", "username", "user", "credentials", "cred"}

func invalid(msg string) error { return contracts.Errf(contracts.ErrInvalid, msg) }

// NeedsMount reports whether the target must be mounted by a Mounter before use.
func (t Target) NeedsMount() bool { return t.Kind != KindLocal }

// Validate checks the target for structural correctness. It does not touch
// the filesystem.
func (t Target) Validate() error {
	if !idRe.MatchString(t.ID) {
		return invalid("target id must match " + idRe.String())
	}
	if !t.Kind.Valid() {
		return invalid("unknown target kind " + string(t.Kind))
	}
	if t.MountPoint == "" || !path.IsAbs(t.MountPoint) || path.Clean(t.MountPoint) != t.MountPoint {
		return invalid("mount_point must be a clean absolute path")
	}
	if t.MountPoint == "/" {
		return invalid("mount_point must not be /")
	}
	switch t.Kind {
	case KindLocal:
		if t.Source != "" {
			return invalid("local target must not have a source")
		}
	case KindUSB, KindSSD:
		if !devRe.MatchString(t.Source) {
			return invalid("usb/ssd source must be /dev/..., UUID=, PARTUUID= or LABEL=")
		}
	case KindSMB:
		if !smbRe.MatchString(t.Source) {
			return invalid("smb source must look like //host/share")
		}
	case KindNFS:
		if !nfsRe.MatchString(t.Source) {
			return invalid("nfs source must look like host:/export")
		}
	}
	if t.CredentialRef != "" && t.Kind != KindSMB {
		return invalid("credential_ref is only supported for smb targets")
	}
	for _, o := range t.Options {
		if !optionRe.MatchString(o) {
			return invalid("invalid mount option " + quoteOpt(o))
		}
		key := strings.ToLower(strings.SplitN(o, "=", 2)[0])
		for _, s := range secretOptions {
			if key == s {
				return invalid("mount option " + key + " must not be set; use credential_ref")
			}
		}
	}
	return nil
}

// quoteOpt keeps error messages short and avoids echoing secrets verbatim.
func quoteOpt(o string) string {
	if i := strings.IndexByte(o, '='); i >= 0 {
		o = o[:i] + "=…"
	}
	if len(o) > 40 {
		o = o[:40] + "…"
	}
	return `"` + o + `"`
}

// Mounter mounts and unmounts targets. The host agent provides the real
// implementation (it holds the privileges); csd-app only calls this interface.
type Mounter interface {
	Mount(ctx context.Context, t Target) error
	Unmount(ctx context.Context, mountPoint string) error
	IsMounted(ctx context.Context, mountPoint string) (bool, error)
}
