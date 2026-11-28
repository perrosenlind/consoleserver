package backup

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const (
	manifestPath   = "manifest.json"
	sectionsPrefix = "sections/"
	secretsPath    = "secrets/secrets.sealed.json"

	// SecretsEncryption is the manifest value for the sealed secrets file.
	SecretsEncryption = "argon2id+xchacha20poly1305"
)

// Limits bound what Import will read from an untrusted archive.
type Limits struct {
	MaxArchiveBytes int64 // compressed archive size (default 256 MiB)
	MaxEntryBytes   int64 // decompressed size of one entry (default 64 MiB)
	MaxTotalBytes   int64 // decompressed size of all entries (default 256 MiB)
	MaxEntries      int   // default 256
}

func (l *Limits) defaults() {
	if l.MaxArchiveBytes <= 0 {
		l.MaxArchiveBytes = 256 << 20
	}
	if l.MaxEntryBytes <= 0 {
		l.MaxEntryBytes = 64 << 20
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = 256 << 20
	}
	if l.MaxEntries <= 0 {
		l.MaxEntries = 256
	}
}

// Config configures a Service.
type Config struct {
	Registry       *Registry
	Transactor     Transactor     // required for non-dry-run Import
	Secrets        SecretsArchive // optional; required to include/restore secrets
	ProductVersion string
	Limits         Limits
	Now            func() time.Time
}

// Service exports and imports configuration archives.
type Service struct {
	cfg Config
}

// New validates cfg and returns a Service.
func New(cfg Config) (*Service, error) {
	if cfg.Registry == nil {
		return nil, fmt.Errorf("backup: registry required")
	}
	if cfg.Now == nil {
		cfg.Now = contracts.Now
	}
	cfg.Limits.defaults()
	return &Service{cfg: cfg}, nil
}

// ExportOptions selects what to export.
type ExportOptions struct {
	// Sections limits the export to these names; empty means all registered.
	Sections []string
	// IncludeSecrets adds the vault, sealed with Passphrase. Off by default.
	IncludeSecrets bool
	Passphrase     []byte
	Principal      contracts.Principal
}

func invalid(format string, a ...any) error {
	return &contracts.Error{Code: contracts.ErrInvalid, Message: fmt.Sprintf(format, a...)}
}

func checksum(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

// Export streams an archive to w and returns its manifest.
func (s *Service) Export(ctx context.Context, w io.Writer, opt ExportOptions) (Manifest, error) {
	names := opt.Sections
	if len(names) == 0 {
		names = s.cfg.Registry.Sections()
	}
	seen := map[string]bool{}
	for _, n := range names {
		if _, ok := s.cfg.Registry.byName[n]; !ok {
			return Manifest{}, invalid("unknown section %q", n)
		}
		if seen[n] {
			return Manifest{}, invalid("duplicate section %q", n)
		}
		seen[n] = true
	}
	if opt.IncludeSecrets && s.cfg.Secrets == nil {
		return Manifest{}, contracts.Errf(contracts.ErrUnavailable, "secrets vault not available")
	}
	if opt.IncludeSecrets && len(opt.Passphrase) == 0 {
		return Manifest{}, invalid("an export passphrase is required to include secrets")
	}
	m := Manifest{
		FormatVersion:  s.cfg.Registry.current,
		ProductVersion: s.cfg.ProductVersion,
		CreatedAt:      s.cfg.Now().UTC().Format(time.RFC3339Nano),
		Sections:       []string{},
		Checksums:      map[string]string{},
	}
	zw := zip.NewWriter(w)
	put := func(name string, b []byte) error {
		fw, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: s.cfg.Now().UTC()})
		if err != nil {
			return err
		}
		_, err = fw.Write(b)
		return err
	}
	for _, n := range names {
		if err := ctx.Err(); err != nil {
			return Manifest{}, err
		}
		data, err := s.cfg.Registry.byName[n].Export(ctx)
		if err != nil {
			return Manifest{}, fmt.Errorf("backup: export %s: %w", n, err)
		}
		if !json.Valid(data) {
			return Manifest{}, fmt.Errorf("backup: export %s: invalid JSON", n)
		}
		var buf bytes.Buffer
		if err := json.Indent(&buf, data, "", "  "); err != nil {
			return Manifest{}, err
		}
		p := sectionsPrefix + n + ".json"
		if err := put(p, buf.Bytes()); err != nil {
			return Manifest{}, err
		}
		m.Sections = append(m.Sections, n)
		m.Checksums[p] = checksum(buf.Bytes())
	}
	if opt.IncludeSecrets {
		blob, err := s.cfg.Secrets.ExportSealed(ctx, opt.Passphrase, opt.Principal)
		if err != nil {
			return Manifest{}, fmt.Errorf("backup: export secrets: %w", err)
		}
		if err := put(secretsPath, blob); err != nil {
			return Manifest{}, err
		}
		m.SecretsIncluded = true
		m.SecretsEncryption = SecretsEncryption
		m.Checksums[secretsPath] = checksum(blob)
	}
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return Manifest{}, err
	}
	if err := put(manifestPath, mb); err != nil {
		return Manifest{}, err
	}
	if err := zw.Close(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// ImportOptions controls Import.
type ImportOptions struct {
	Mode   Mode
	DryRun bool
	// Sections limits the import to these names; empty means all in the archive.
	Sections []string
	// IgnoreUnknown skips archive sections this build does not know
	// (reported as Skipped). If false, such an archive is rejected.
	IgnoreUnknown bool
	// SkipSecrets ignores a sealed secrets file even if present.
	SkipSecrets bool
	// Passphrase opens the sealed secrets file.
	Passphrase []byte
	Principal  contracts.Principal
}

type archive struct {
	manifest Manifest
	sections map[string]json.RawMessage
	secrets  []byte
}

// validName accepts only the fixed layout; anything else is rejected.
func validName(name string) (kind, section string, ok bool) {
	if name == "" || strings.ContainsAny(name, "\\\x00") || path.IsAbs(name) || path.Clean(name) != name {
		return "", "", false
	}
	switch {
	case name == manifestPath:
		return "manifest", "", true
	case name == secretsPath:
		return "secrets", "", true
	case strings.HasPrefix(name, sectionsPrefix) && strings.HasSuffix(name, ".json"):
		n := strings.TrimSuffix(strings.TrimPrefix(name, sectionsPrefix), ".json")
		if sectionNameRe.MatchString(n) {
			return "section", n, true
		}
	}
	return "", "", false
}

// readArchive parses and verifies an archive: layout, sizes, checksums, manifest consistency.
func (s *Service) readArchive(r io.ReaderAt, size int64) (*archive, error) {
	lim := s.cfg.Limits
	if size > lim.MaxArchiveBytes {
		return nil, contracts.Errf(contracts.ErrResourceLimit, "archive too large")
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, invalid("not a backup archive: %v", err)
	}
	if len(zr.File) > lim.MaxEntries {
		return nil, contracts.Errf(contracts.ErrResourceLimit, "too many archive entries")
	}
	files := map[string][]byte{}
	sections := map[string]json.RawMessage{}
	var total int64
	var manifestRaw, secrets []byte
	for _, f := range zr.File {
		kind, sec, ok := validName(f.Name)
		if !ok || f.FileInfo().IsDir() {
			return nil, invalid("unexpected archive entry %q", f.Name)
		}
		if _, dup := files[f.Name]; dup {
			return nil, invalid("duplicate archive entry %q", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, invalid("archive entry %q: %v", f.Name, err)
		}
		// Never trust the header's size: read through a limit.
		b, err := io.ReadAll(io.LimitReader(rc, lim.MaxEntryBytes+1))
		_ = rc.Close()
		if err != nil {
			return nil, invalid("archive entry %q: %v", f.Name, err)
		}
		if int64(len(b)) > lim.MaxEntryBytes {
			return nil, contracts.Errf(contracts.ErrResourceLimit, "archive entry too large: "+f.Name)
		}
		total += int64(len(b))
		if total > lim.MaxTotalBytes {
			return nil, contracts.Errf(contracts.ErrResourceLimit, "archive content too large")
		}
		files[f.Name] = b
		switch kind {
		case "manifest":
			manifestRaw = b
		case "secrets":
			secrets = b
		case "section":
			sections[sec] = b
		}
	}
	if manifestRaw == nil {
		return nil, invalid("archive has no manifest.json")
	}
	var m Manifest
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		return nil, invalid("manifest.json: %v", err)
	}
	if m.FormatVersion < 1 {
		return nil, invalid("manifest: bad format_version %d", m.FormatVersion)
	}
	if m.FormatVersion > s.cfg.Registry.current {
		return nil, invalid("archive format_version %d is newer than supported %d", m.FormatVersion, s.cfg.Registry.current)
	}
	// Every file except the manifest has a matching checksum, and vice versa.
	for name, b := range files {
		if name == manifestPath {
			continue
		}
		want, ok := m.Checksums[name]
		if !ok {
			return nil, invalid("archive entry %q not in manifest checksums", name)
		}
		if checksum(b) != want {
			return nil, invalid("checksum mismatch for %q", name)
		}
	}
	for name := range m.Checksums {
		if _, ok := files[name]; !ok {
			return nil, invalid("manifest lists missing entry %q", name)
		}
	}
	listed := map[string]bool{}
	for _, n := range m.Sections {
		if listed[n] {
			return nil, invalid("manifest lists section %q twice", n)
		}
		listed[n] = true
		if _, ok := sections[n]; !ok {
			return nil, invalid("manifest lists missing section %q", n)
		}
	}
	if len(listed) != len(sections) {
		return nil, invalid("archive sections do not match manifest")
	}
	if m.SecretsIncluded != (secrets != nil) {
		return nil, invalid("manifest secrets_included does not match archive")
	}
	if m.SecretsIncluded && m.SecretsEncryption != SecretsEncryption {
		return nil, invalid("unsupported secrets encryption %q", m.SecretsEncryption)
	}
	return &archive{manifest: m, sections: sections, secrets: secrets}, nil
}

// Import verifies, diffs and (unless DryRun) applies an archive. r must
// provide size bytes. On any validation error nothing is written.
func (s *Service) Import(ctx context.Context, r io.ReaderAt, size int64, opt ImportOptions) (ImportReport, error) {
	if !opt.Mode.Valid() {
		return ImportReport{}, invalid("mode must be replace or merge")
	}
	if !opt.DryRun && s.cfg.Transactor == nil {
		return ImportReport{}, contracts.Errf(contracts.ErrUnavailable, "no transactor configured")
	}
	a, err := s.readArchive(r, size)
	if err != nil {
		return ImportReport{}, err
	}
	rep := ImportReport{Manifest: a.manifest, Mode: opt.Mode, DryRun: opt.DryRun}
	if a.manifest.FormatVersion < s.cfg.Registry.current {
		rep.MigratedFrom = a.manifest.FormatVersion
		if err := s.cfg.Registry.migrate(a.manifest.FormatVersion, a.sections); err != nil {
			return ImportReport{}, err
		}
	}

	// Select sections in registration order (dependency order).
	want := map[string]bool{}
	for _, n := range opt.Sections {
		if _, ok := a.sections[n]; !ok {
			return ImportReport{}, invalid("section %q not in archive", n)
		}
		want[n] = true
	}
	var apply []Section
	for _, sec := range s.cfg.Registry.sections {
		n := sec.Name()
		if _, ok := a.sections[n]; !ok {
			continue
		}
		if len(want) > 0 && !want[n] {
			rep.Sections = append(rep.Sections, SectionDiff{Name: n, Skipped: true, Note: "not selected"})
			continue
		}
		apply = append(apply, sec)
	}
	for _, n := range sortedKeys(a.sections) {
		if _, ok := s.cfg.Registry.byName[n]; ok {
			continue
		}
		if !opt.IgnoreUnknown && (len(want) == 0 || want[n]) {
			return ImportReport{}, invalid("archive section %q is not supported by this version", n)
		}
		rep.Sections = append(rep.Sections, SectionDiff{Name: n, Skipped: true, Note: "unknown section"})
	}

	for _, sec := range apply {
		if err := sec.Validate(a.sections[sec.Name()]); err != nil {
			return ImportReport{}, invalid("section %s: %v", sec.Name(), err)
		}
	}

	useSecrets := a.secrets != nil && !opt.SkipSecrets
	if useSecrets {
		if s.cfg.Secrets == nil {
			return ImportReport{}, contracts.Errf(contracts.ErrUnavailable, "secrets vault not available")
		}
		if len(opt.Passphrase) == 0 {
			return ImportReport{}, invalid("archive contains secrets: passphrase required (or skip secrets)")
		}
		// Authenticate and validate before anything is applied, in dry-run too.
		add, upd, rem, err := s.cfg.Secrets.ImportSealed(ctx, a.secrets, opt.Passphrase, opt.Mode == ModeReplace, true, opt.Principal)
		if err != nil {
			return ImportReport{}, fmt.Errorf("backup: secrets: %w", err)
		}
		rep.Secrets = &SecretsSummary{Added: add, Updated: upd, Removed: rem}
	}

	var diffs []SectionDiff
	for _, sec := range apply {
		d, err := s.diff(ctx, sec, a.sections[sec.Name()], opt.Mode)
		if err != nil {
			return ImportReport{}, err
		}
		diffs = append(diffs, d)
	}
	rep.Sections = append(diffs, rep.Sections...)
	if opt.DryRun {
		return rep, nil
	}

	txCtx, tx, err := s.cfg.Transactor.Begin(ctx)
	if err != nil {
		return ImportReport{}, fmt.Errorf("backup: begin: %w", err)
	}
	for _, sec := range apply {
		if err := sec.Import(txCtx, a.sections[sec.Name()], opt.Mode); err != nil {
			if rbErr := tx.Rollback(); rbErr != nil {
				return ImportReport{}, fmt.Errorf("backup: import %s: %w (rollback failed: %v)", sec.Name(), err, rbErr)
			}
			return ImportReport{}, fmt.Errorf("backup: import %s: %w (rolled back)", sec.Name(), err)
		}
	}
	if err := tx.Commit(); err != nil {
		_ = tx.Rollback()
		return ImportReport{}, fmt.Errorf("backup: commit: %w", err)
	}
	if useSecrets {
		add, upd, rem, err := s.cfg.Secrets.ImportSealed(ctx, a.secrets, opt.Passphrase, opt.Mode == ModeReplace, false, opt.Principal)
		if err != nil {
			return rep, fmt.Errorf("backup: configuration was applied but restoring secrets failed: %w", err)
		}
		rep.Secrets = &SecretsSummary{Added: add, Updated: upd, Removed: rem, Applied: true}
	}
	return rep, nil
}

func (s *Service) diff(ctx context.Context, sec Section, data json.RawMessage, mode Mode) (SectionDiff, error) {
	if d, ok := sec.(Differ); ok {
		out, err := d.Diff(ctx, data, mode)
		if err != nil {
			return SectionDiff{}, fmt.Errorf("backup: diff %s: %w", sec.Name(), err)
		}
		out.Name = sec.Name()
		return out, nil
	}
	cur, err := sec.Export(ctx)
	if err != nil {
		return SectionDiff{Name: sec.Name(), Note: "current configuration unavailable: " + err.Error()}, nil
	}
	d := genericDiff(cur, data, mode)
	d.Name = sec.Name()
	return d, nil
}

// genericDiff compares two documents. Arrays of objects with an "id" (or
// "name") string key are diffed per item; anything else as a whole.
func genericDiff(cur, next json.RawMessage, mode Mode) SectionDiff {
	ci, cok := keyed(cur)
	ni, nok := keyed(next)
	if !cok || !nok {
		if canonical(cur) == canonical(next) {
			return SectionDiff{Unchanged: 1}
		}
		return SectionDiff{Changed: 1, Note: "compared as a whole"}
	}
	var d SectionDiff
	for k, v := range ni {
		old, ok := ci[k]
		switch {
		case !ok:
			d.Added++
		case old == v:
			d.Unchanged++
		default:
			d.Changed++
		}
	}
	for k := range ci {
		if _, ok := ni[k]; !ok {
			if mode == ModeReplace {
				d.Removed++
			} else {
				d.Unchanged++
			}
		}
	}
	return d
}

// keyed maps id -> canonical item JSON if doc is an array of keyed objects.
func keyed(doc json.RawMessage) (map[string]string, bool) {
	var items []map[string]any
	if err := json.Unmarshal(doc, &items); err != nil {
		return nil, false
	}
	out := make(map[string]string, len(items))
	for _, it := range items {
		k, ok := it["id"].(string)
		if !ok {
			if k, ok = it["name"].(string); !ok {
				return nil, false
			}
		}
		if _, dup := out[k]; dup {
			return nil, false
		}
		b, _ := json.Marshal(it) // map keys are sorted: canonical
		out[k] = string(b)
	}
	return out, true
}

func canonical(doc json.RawMessage) string {
	var v any
	if err := json.Unmarshal(doc, &v); err != nil {
		return string(doc)
	}
	b, _ := json.Marshal(v)
	return string(b)
}
