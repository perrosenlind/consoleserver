// Package bundle implements the signed csd update bundle format (docs/13-update-recovery.md §3,
// requirements §78): an uncompressed tar whose first member is manifest.json, second
// manifest.json.minisig (a minisign-compatible Ed25519 signature over the exact manifest bytes),
// followed by the payload members listed in the manifest, each bound by SHA-256 and size.
//
// Verification is streaming: the manifest and signature are at most a few KiB and are checked
// before any payload byte is read, then each payload member is hashed while it is read with a fixed
// 32 KiB buffer, so a bundle of any size verifies in constant memory (Raspberry Pi 3).
package bundle

import (
	"encoding/hex"
	"errors"
	"fmt"
	"path"
	"regexp"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// Member names inside the tar.
const (
	ManifestName  = "manifest.json"
	SignatureName = "manifest.json.minisig"
	PayloadPrefix = "payload/"
)

// FormatVersion is the manifest format this package writes and reads.
const FormatVersion = 1

// Product is the product name expected in manifests.
const Product = "csd"

// Target kinds.
const (
	KindCore           = "core"            // csd release tarball (installer layout)
	KindImages         = "images"          // OCI image archive (docker/podman load)
	KindVendorProfiles = "vendor-profiles" // data-only vendor profile set (tar or tar.gz)
	KindPlugins        = "plugins"         // signed plugin package (.cspkg / tar.gz)
)

// Limits on untrusted manifests.
const (
	MaxManifestSize = 1 << 20
	MaxTargets      = 256
	maxPathLen      = 255
	maxNotesLen     = 64 << 10
)

// Manifest describes a bundle. All fields are covered by the signature.
type Manifest struct {
	FormatVersion  int         `json:"format_version"`
	Product        string      `json:"product"`
	Version        string      `json:"version"` // release version, e.g. "1.5.0"
	BundleID       string      `json:"bundle_id,omitempty"`
	Channel        string      `json:"channel,omitempty"`
	ReleaseSeq     uint64      `json:"release_seq,omitempty"`
	CreatedAt      time.Time   `json:"created_at"`
	MinFromVersion string      `json:"min_from_version,omitempty"`
	MinFreeBytes   int64       `json:"min_free_bytes,omitempty"`
	BreakingSchema bool        `json:"breaking_schema,omitempty"` // ADR-025: rollback restores the DB copy
	HealthGate     *HealthGate `json:"health_gate,omitempty"`
	Targets        []Target    `json:"targets"`
	ReleaseNotes   string      `json:"release_notes,omitempty"`
	// SuccessorKeys are minisign public key lines (base64) that become trusted once this bundle is
	// installed (key rotation). RevokedKeys are key ids to distrust. Both are authenticated by the
	// manifest signature.
	SuccessorKeys []string `json:"successor_keys,omitempty"`
	RevokedKeys   []string `json:"revoked_keys,omitempty"`
}

// HealthGate overrides the default post-activation health gate.
type HealthGate struct {
	Timeout   string `json:"timeout,omitempty"`    // Go duration, default 180s
	StableFor string `json:"stable_for,omitempty"` // Go duration, default 30s
}

// Target is one payload member.
type Target struct {
	Kind    string `json:"kind"`
	ID      string `json:"id,omitempty"`      // plugin id, image component or vendor library id
	Version string `json:"version,omitempty"` // defaults to the manifest version
	Arch    string `json:"arch,omitempty"`    // "linux/arm64", "linux/arm/v7", "linux/amd64"; "" = any
	Path    string `json:"path"`              // "payload/..."
	SHA256  string `json:"sha256"`            // lowercase hex
	Size    int64  `json:"size"`
	Digest  string `json:"digest,omitempty"` // image digest (informational)
}

// EffectiveVersion returns the target version, defaulting to the manifest version.
func (t Target) EffectiveVersion(m *Manifest) string {
	if t.Version != "" {
		return t.Version
	}
	return m.Version
}

// AppliesTo reports whether the target is for arch (or arch-independent).
func (t Target) AppliesTo(arch string) bool { return t.Arch == "" || t.Arch == "any" || t.Arch == arch }

// ErrInvalidManifest wraps every manifest validation failure.
var ErrInvalidManifest = errors.New("bundle: invalid manifest")

func invalidf(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidManifest, fmt.Sprintf(format, a...))
}

var validKinds = map[string]bool{KindCore: true, KindImages: true, KindVendorProfiles: true, KindPlugins: true}

// Validate checks structure and limits. It does not check signatures or hashes.
func (m *Manifest) Validate() error {
	if m.FormatVersion != FormatVersion {
		return invalidf("format_version %d not supported (want %d)", m.FormatVersion, FormatVersion)
	}
	if m.Product != Product {
		return invalidf("product %q is not %q", m.Product, Product)
	}
	if _, err := ParseVersion(m.Version); err != nil {
		return invalidf("version: %v", err)
	}
	if m.MinFromVersion != "" {
		if _, err := ParseVersion(m.MinFromVersion); err != nil {
			return invalidf("min_from_version: %v", err)
		}
	}
	if m.CreatedAt.IsZero() {
		return invalidf("created_at missing")
	}
	if m.MinFreeBytes < 0 {
		return invalidf("min_free_bytes negative")
	}
	if len(m.ReleaseNotes) > maxNotesLen {
		return invalidf("release_notes too long")
	}
	if m.HealthGate != nil {
		for _, d := range []string{m.HealthGate.Timeout, m.HealthGate.StableFor} {
			if d == "" {
				continue
			}
			if v, err := time.ParseDuration(d); err != nil || v <= 0 || v > time.Hour {
				return invalidf("health_gate duration %q", d)
			}
		}
	}
	if len(m.Targets) == 0 {
		return invalidf("no targets")
	}
	if len(m.Targets) > MaxTargets {
		return invalidf("more than %d targets", MaxTargets)
	}
	seen := map[string]bool{}
	for i, t := range m.Targets {
		if !validKinds[t.Kind] {
			return invalidf("targets[%d]: unknown kind %q", i, t.Kind)
		}
		if err := checkPayloadPath(t.Path); err != nil {
			return invalidf("targets[%d]: %v", i, err)
		}
		if seen[t.Path] {
			return invalidf("targets[%d]: duplicate path %q", i, t.Path)
		}
		seen[t.Path] = true
		if b, err := hex.DecodeString(t.SHA256); err != nil || len(b) != 32 || strings.ToLower(t.SHA256) != t.SHA256 {
			return invalidf("targets[%d]: sha256 must be 64 lowercase hex digits", i)
		}
		if t.Size < 0 {
			return invalidf("targets[%d]: negative size", i)
		}
		if t.Version != "" {
			// Core releases are semantic versions; data targets (vendor libraries, plugins,
			// images) may use other schemes such as "2026.11", but must be path-safe.
			if t.Kind == KindCore {
				if _, err := ParseVersion(t.Version); err != nil {
					return invalidf("targets[%d]: version: %v", i, err)
				}
			} else if !versionRE.MatchString(t.Version) {
				return invalidf("targets[%d]: invalid version %q", i, t.Version)
			}
		}
		if t.Arch != "" && t.Arch != "any" && !validArch(t.Arch) {
			return invalidf("targets[%d]: arch %q", i, t.Arch)
		}
		if (t.Kind == KindPlugins || t.Kind == KindImages) && !validID(t.ID) {
			return invalidf("targets[%d]: %s target needs an id", i, t.Kind)
		}
		if t.ID != "" && !validID(t.ID) {
			return invalidf("targets[%d]: invalid id %q", i, t.ID)
		}
	}
	return nil
}

func checkPayloadPath(p string) error {
	if len(p) > maxPathLen || !strings.HasPrefix(p, PayloadPrefix) || len(p) == len(PayloadPrefix) {
		return fmt.Errorf("path %q must be below %s", p, PayloadPrefix)
	}
	if path.Clean(p) != p || strings.Contains(p, "\\") || strings.ContainsAny(p, "\x00\n") {
		return fmt.Errorf("path %q is not clean", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." || seg == "." || seg == "" {
			return fmt.Errorf("path %q is not clean", p)
		}
	}
	return nil
}

func validArch(a string) bool {
	switch a {
	case "linux/arm64", "linux/arm/v7", "linux/amd64", "linux/arm/v6", "linux/386", "linux/riscv64":
		return true
	}
	return false
}

func validID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i, r := range s {
		ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || (i > 0 && (r == '-' || r == '_' || r == '.'))
		if !ok {
			return false
		}
	}
	return true
}

var versionRE = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$`)

// HostArch returns the platform string of the running binary, e.g. "linux/arm/v7".
func HostArch() string {
	return platform(runtime.GOOS, runtime.GOARCH, goarm())
}

func platform(goos, goarch, arm string) string {
	if goarch == "arm" {
		if arm == "" {
			arm = "7"
		}
		return goos + "/arm/v" + strings.TrimSuffix(strings.TrimSuffix(arm, ",softfloat"), ",hardfloat")
	}
	return goos + "/" + goarch
}

func goarm() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "GOARM" {
				return s.Value
			}
		}
	}
	return ""
}

// Version is a parsed "MAJOR.MINOR.PATCH[-pre][+build]" version (a leading "v" is accepted).
type Version struct {
	Major, Minor, Patch int
	Pre                 string
}

// ParseVersion parses a semantic version. "dev" is rejected.
func ParseVersion(s string) (Version, error) {
	var v Version
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '-'); i >= 0 {
		v.Pre = s[i+1:]
		s = s[:i]
		if v.Pre == "" {
			return v, errors.New("empty pre-release")
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return v, fmt.Errorf("%q is not MAJOR.MINOR.PATCH", s)
	}
	nums := []*int{&v.Major, &v.Minor, &v.Patch}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 1<<20 || (len(p) > 1 && p[0] == '0') {
			return v, fmt.Errorf("%q is not MAJOR.MINOR.PATCH", s)
		}
		*nums[i] = n
	}
	return v, nil
}

// Compare returns -1, 0 or +1. A pre-release sorts before its release; pre-release identifiers are
// compared lexically.
func (v Version) Compare(o Version) int {
	for _, d := range [][2]int{{v.Major, o.Major}, {v.Minor, o.Minor}, {v.Patch, o.Patch}} {
		if d[0] != d[1] {
			if d[0] < d[1] {
				return -1
			}
			return 1
		}
	}
	switch {
	case v.Pre == o.Pre:
		return 0
	case v.Pre == "":
		return 1
	case o.Pre == "":
		return -1
	case v.Pre < o.Pre:
		return -1
	}
	return 1
}

// CompareVersions compares two version strings; unparsable versions sort first.
func CompareVersions(a, b string) int {
	va, ea := ParseVersion(a)
	vb, eb := ParseVersion(b)
	switch {
	case ea != nil && eb != nil:
		return strings.Compare(a, b)
	case ea != nil:
		return -1
	case eb != nil:
		return 1
	}
	return va.Compare(vb)
}
