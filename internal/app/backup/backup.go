// Package backup implements full configuration export/import (§70).
//
// An archive is a ZIP file:
//
//	manifest.json                  Manifest: format/product version, sections, checksums
//	sections/<name>.json           one JSON document per registered Section
//	secrets/secrets.sealed.json    optional: vault secrets sealed with an export passphrase
//
// Secrets are excluded by default. When they are included, the archive holds
// only the sealed blob produced by the vault (argon2id with the parameters
// stored in the blob, plus XChaCha20-Poly1305). It never holds cleartext.
// This package never sees plaintext secrets: it moves the sealed blob through
// the SecretsArchive interface.
//
// Security: an export with IncludeSecrets is equivalent to reading every
// secret, because the caller picks the passphrase. Expose it only on
// restricted paths (csdctl, local access); see the secrets package doc.
//
// Import is untrusted input. Entry names, sizes and checksums are verified
// before any section sees its data. The vault caps the KDF parameters inside
// the sealed blob. Migrations run before validation. Import can dry-run (a
// diff summary, nothing written) and applies all sections inside a single
// Tx.
//
// Atomicity gap: the vault is file-based and is not part of the DB
// transaction. Sections are committed first, then secrets are imported. If
// the secrets import fails after the commit, the configuration stays applied
// and the error says so. The secrets blob is fully authenticated during the
// pre-apply validation, so only an I/O failure can cause this.
package backup

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// FormatVersion is the archive format this build writes.
const FormatVersion = 1

// Mode selects how imported data combines with existing configuration.
type Mode string

const (
	// ModeReplace makes the section exactly equal to the backup.
	ModeReplace Mode = "replace"
	// ModeMerge adds and updates items from the backup and keeps items missing from it.
	ModeMerge Mode = "merge"
)

// Valid reports whether m is a known mode.
func (m Mode) Valid() bool { return m == ModeReplace || m == ModeMerge }

// Section is one exportable configuration area, implemented by the owning
// service and registered with the Registry.
type Section interface {
	Name() string
	// Export returns the section's full configuration as JSON. Secret values
	// must not appear here; reference vault secrets by id.
	Export(ctx context.Context) (json.RawMessage, error)
	// Validate checks an (already migrated) document without side effects.
	Validate(data json.RawMessage) error
	// Import applies the document. ctx carries the transaction from Transactor.Begin.
	Import(ctx context.Context, data json.RawMessage, mode Mode) error
}

// Differ may be implemented by a Section for a precise dry-run diff.
// Without it, a generic diff compares Export() output with the backup.
type Differ interface {
	Diff(ctx context.Context, data json.RawMessage, mode Mode) (SectionDiff, error)
}

// Tx is one configuration transaction.
type Tx interface {
	Commit() error
	Rollback() error
}

// Transactor begins a transaction. The returned context carries it to
// Section.Import calls, so the DB layer decides how sections find it.
type Transactor interface {
	Begin(ctx context.Context) (context.Context, Tx, error)
}

// SecretsArchive is implemented by the secrets vault (*secrets.Vault). It
// exchanges only sealed (passphrase-encrypted) blobs.
type SecretsArchive interface {
	ExportSealed(ctx context.Context, passphrase []byte, p contracts.Principal) ([]byte, error)
	ImportSealed(ctx context.Context, blob, passphrase []byte, replace, dryRun bool, p contracts.Principal) (added, updated, removed int, err error)
}

// Migration upgrades the section documents of an archive from format
// version `from` to from+1, in place. Keys are section names.
type Migration func(sections map[string]json.RawMessage) error

// StandardSections are the canonical section names (§70). Owning services
// register a Section under these names. The registry accepts other
// well-formed names too, for plugins.
var StandardSections = []string{
	"settings", "adapters", "devices", "groups", "serial_params", "profiles", "macros", "triggers",
	"workflows", "schedules", "scripts", "network", "dhcp", "dns", "nat", "ap", "ntp", "syslog",
	"storage", "retention", "notifications", "workspaces", "plugins", "risk_rules", "redaction_rules",
	"maintenance_windows",
}

var sectionNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Registry holds the sections and migrations. Register everything at
// startup, before the first Export or Import. Registry is not safe for
// concurrent registration.
type Registry struct {
	sections   []Section
	byName     map[string]Section
	migrations map[int]Migration
	current    int // format version written/accepted; FormatVersion except in tests
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{byName: map[string]Section{}, migrations: map[int]Migration{}, current: FormatVersion}
}

// Register adds a section. Import applies sections in registration order,
// so register dependencies (adapters before devices, ...) first.
func (r *Registry) Register(s Section) error {
	if s == nil {
		return fmt.Errorf("backup: nil section")
	}
	n := s.Name()
	if !sectionNameRe.MatchString(n) {
		return fmt.Errorf("backup: invalid section name %q", n)
	}
	if _, dup := r.byName[n]; dup {
		return fmt.Errorf("backup: section %q already registered", n)
	}
	r.byName[n] = s
	r.sections = append(r.sections, s)
	return nil
}

// RegisterMigration registers the upgrade from format version from to from+1.
func (r *Registry) RegisterMigration(from int, m Migration) error {
	if from < 1 || from >= r.current || m == nil {
		return fmt.Errorf("backup: invalid migration from version %d", from)
	}
	if _, dup := r.migrations[from]; dup {
		return fmt.Errorf("backup: migration from %d already registered", from)
	}
	r.migrations[from] = m
	return nil
}

// Sections returns the registered section names in registration order.
func (r *Registry) Sections() []string {
	out := make([]string, len(r.sections))
	for i, s := range r.sections {
		out[i] = s.Name()
	}
	return out
}

// migrate upgrades docs from version `from` to FormatVersion.
func (r *Registry) migrate(from int, docs map[string]json.RawMessage) error {
	for v := from; v < r.current; v++ {
		m, ok := r.migrations[v]
		if !ok {
			return fmt.Errorf("backup: no migration from format version %d", v)
		}
		if err := m(docs); err != nil {
			return fmt.Errorf("backup: migration from version %d: %w", v, err)
		}
	}
	return nil
}

// Manifest is manifest.json.
type Manifest struct {
	FormatVersion     int               `json:"format_version"`
	ProductVersion    string            `json:"product_version"`
	CreatedAt         string            `json:"created_at"` // RFC3339Nano UTC
	Sections          []string          `json:"sections"`
	SecretsIncluded   bool              `json:"secrets_included"`
	SecretsEncryption string            `json:"secrets_encryption,omitempty"`
	Checksums         map[string]string `json:"checksums"` // archive path -> "sha256:<hex>"
}

// SectionDiff summarizes what importing a section would change.
type SectionDiff struct {
	Name      string `json:"name"`
	Added     int    `json:"added"`
	Changed   int    `json:"changed"`
	Removed   int    `json:"removed"`
	Unchanged int    `json:"unchanged"`
	Note      string `json:"note,omitempty"`
	Skipped   bool   `json:"skipped,omitempty"` // in archive but not imported (filtered or unknown)
}

// SecretsSummary reports the secrets part of an import.
type SecretsSummary struct {
	Added   int  `json:"added"`
	Updated int  `json:"updated"`
	Removed int  `json:"removed"`
	Applied bool `json:"applied"`
}

// ImportReport is the result of Import (and of a dry run).
type ImportReport struct {
	Manifest     Manifest        `json:"manifest"`
	Mode         Mode            `json:"mode"`
	DryRun       bool            `json:"dry_run"`
	MigratedFrom int             `json:"migrated_from,omitempty"`
	Sections     []SectionDiff   `json:"sections"`
	Secrets      *SecretsSummary `json:"secrets,omitempty"`
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
