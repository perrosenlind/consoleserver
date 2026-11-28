package vendor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	vendorprofiles "github.com/perrosenlind/consoleserver/vendor-profiles"
)

// Limits on runtime-supplied data (bounded resources).
const (
	maxFileSize   = 1 << 20 // 1 MiB per YAML file
	maxVendors    = 64
	maxCommands   = 2000 // per vendor
	maxRules      = 500  // per vendor per kind
	schemaDirName = "schema"
)

// Options configures Load.
type Options struct {
	// BuiltIn is the built-in profile set; nil = embedded vendor-profiles.
	BuiltIn fs.FS
	// Dir is an optional runtime directory with overrides/additions laid out
	// like the built-in set (<vendor>/<file>.yaml, optional manifest.yaml + manifest.sig).
	// Missing directory is not an error.
	Dir string
	// Overlay is used instead of Dir when non-nil (tests).
	Overlay fs.FS
	// PublicKeys verify manifest.sig of the runtime set.
	PublicKeys []ed25519.PublicKey
	// RequireSigned rejects the runtime set unless manifest.sig verifies.
	RequireSigned bool
	Logger        *slog.Logger
}

// schemas holds the compiled JSON Schemas by file kind.
type schemas map[string]*schema

var schemaFiles = map[string]string{
	FileProfile:   "profile.schema.json",
	FileCLI:       "cli-library.schema.json",
	FileRisk:      "risk.schema.json",
	FileHighlight: "highlight.schema.json",
	FileCapture:   "capture.schema.json",
	FileManifest:  "manifest.schema.json",
	FileCommon:    "common.schema.json",
}

func loadSchemas(fsys fs.FS) (schemas, error) {
	out := make(schemas, len(schemaFiles))
	for kind, name := range schemaFiles {
		b, err := fs.ReadFile(fsys, path.Join(schemaDirName, name))
		if err != nil {
			return nil, fmt.Errorf("schema %s: %w", name, err)
		}
		s, err := compileSchema(b)
		if err != nil {
			return nil, fmt.Errorf("schema %s: %w", name, err)
		}
		out[kind] = s
	}
	return out, nil
}

// ValidationError aggregates all problems found in one file or profile.
type ValidationError struct {
	File   string
	Errors []string
}

func (e *ValidationError) Error() string {
	return e.File + ": " + strings.Join(e.Errors, "; ")
}

// decode reads a YAML file, validates it against the schema of kind and
// strictly decodes it into out.
func (sc schemas) decode(fsys fs.FS, name, kind string, out any) error {
	b, err := readLimited(fsys, name)
	if err != nil {
		return err
	}
	return sc.decodeBytes(name, kind, b, out)
}

func (sc schemas) decodeBytes(name, kind string, b []byte, out any) error {
	var generic any
	if err := yaml.Unmarshal(b, &generic); err != nil {
		return &ValidationError{File: name, Errors: []string{"yaml: " + err.Error()}}
	}
	if generic == nil {
		generic = map[string]any{}
	}
	s := sc[kind]
	if s == nil {
		return fmt.Errorf("%s: no schema for kind %s", name, kind)
	}
	if errs := s.validate(generic); len(errs) > 0 {
		ve := &ValidationError{File: name}
		for _, e := range errs {
			ve.Errors = append(ve.Errors, e.Error())
		}
		return ve
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil && !errors.Is(err, io.EOF) {
		return &ValidationError{File: name, Errors: []string{"decode: " + err.Error()}}
	}
	return nil
}

func readLimited(fsys fs.FS, name string) ([]byte, error) {
	st, err := fs.Stat(fsys, name)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxFileSize {
		return nil, fmt.Errorf("%s: file too large (%d > %d bytes)", name, st.Size(), maxFileSize)
	}
	return fs.ReadFile(fsys, name)
}

func exists(fsys fs.FS, name string) bool {
	_, err := fs.Stat(fsys, name)
	return err == nil
}

// loadProfileDir loads one vendor directory. Files other than profile.yaml are optional.
func (sc schemas) loadProfileDir(fsys fs.FS, dir string) (*Profile, error) {
	p := new(Profile)
	if err := sc.decode(fsys, path.Join(dir, FileProfile), FileProfile, p); err != nil {
		return nil, err
	}
	if err := sc.applyFiles(fsys, dir, p, false); err != nil {
		return nil, err
	}
	return p, nil
}

// applyFiles decodes the optional files of dir into p. With merge, CLI
// commands and risk/redaction rules are merged by id instead of replaced.
func (sc schemas) applyFiles(fsys fs.FS, dir string, p *Profile, merge bool) error {
	if f := path.Join(dir, FileCLI); exists(fsys, f) {
		var lib CLILibrary
		if err := sc.decode(fsys, f, FileCLI, &lib); err != nil {
			return err
		}
		if merge {
			p.CLI = mergeCLI(p.CLI, lib)
		} else {
			p.CLI = lib
		}
	}
	if f := path.Join(dir, FileRisk); exists(fsys, f) {
		var rs RiskSpec
		if err := sc.decode(fsys, f, FileRisk, &rs); err != nil {
			return err
		}
		if merge {
			p.Risk = mergeRisk(p.Risk, rs)
		} else {
			p.Risk = rs
		}
	}
	if f := path.Join(dir, FileHighlight); exists(fsys, f) {
		var hs HighlightSpec
		if err := sc.decode(fsys, f, FileHighlight, &hs); err != nil {
			return err
		}
		p.Highlight = hs
	}
	if f := path.Join(dir, FileCapture); exists(fsys, f) {
		var cs CaptureSpec
		if err := sc.decode(fsys, f, FileCapture, &cs); err != nil {
			return err
		}
		p.Capture = cs
	}
	return nil
}

func mergeCLI(base, over CLILibrary) CLILibrary {
	out := CLILibrary{Synonyms: map[string][]string{}}
	for k, v := range base.Synonyms {
		out.Synonyms[k] = v
	}
	for k, v := range over.Synonyms {
		out.Synonyms[k] = v
	}
	idx := map[string]int{}
	for _, c := range base.Commands {
		idx[commandID(c)] = len(out.Commands)
		out.Commands = append(out.Commands, c)
	}
	for _, c := range over.Commands {
		if i, ok := idx[commandID(c)]; ok {
			out.Commands[i] = c
			continue
		}
		idx[commandID(c)] = len(out.Commands)
		out.Commands = append(out.Commands, c)
	}
	return out
}

func mergeRisk(base, over RiskSpec) RiskSpec {
	var out RiskSpec
	ri := map[string]int{}
	for _, r := range base.Risk {
		ri[r.ID] = len(out.Risk)
		out.Risk = append(out.Risk, r)
	}
	for _, r := range over.Risk {
		if i, ok := ri[r.ID]; ok {
			out.Risk[i] = r
			continue
		}
		ri[r.ID] = len(out.Risk)
		out.Risk = append(out.Risk, r)
	}
	di := map[string]int{}
	for _, r := range base.Redaction {
		di[r.ID] = len(out.Redaction)
		out.Redaction = append(out.Redaction, r)
	}
	for _, r := range over.Redaction {
		if i, ok := di[r.ID]; ok {
			out.Redaction[i] = r
			continue
		}
		di[r.ID] = len(out.Redaction)
		out.Redaction = append(out.Redaction, r)
	}
	return out
}

// commandID returns the command's explicit id or one derived from its template.
func commandID(c Command) string {
	if c.ID != "" {
		return c.ID
	}
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(c.Template) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	return strings.TrimSuffix(b.String(), "-")
}

func vendorDirs(fsys fs.FS) ([]string, error) {
	ents, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() || e.Name() == schemaDirName || strings.HasPrefix(e.Name(), ".") || strings.HasPrefix(e.Name(), "_") {
			continue
		}
		out = append(out, e.Name())
	}
	sort.Strings(out)
	if len(out) > maxVendors {
		return nil, fmt.Errorf("too many vendor directories (%d > %d)", len(out), maxVendors)
	}
	return out, nil
}

// Load reads, validates and compiles the built-in profiles plus runtime
// overrides. Errors in built-in data are fatal; errors in runtime data are
// reported via Registry.Warnings and the affected vendor keeps its built-in
// definition.
func Load(opts Options) (*Registry, error) {
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	builtin := opts.BuiltIn
	if builtin == nil {
		builtin = vendorprofiles.FS
	}
	sc, err := loadSchemas(builtin)
	if err != nil {
		return nil, err
	}
	var man Manifest
	if err := sc.decode(builtin, FileManifest, FileManifest, &man); err != nil {
		return nil, fmt.Errorf("builtin manifest: %w", err)
	}
	var common Common
	if err := sc.decode(builtin, FileCommon, FileCommon, &common); err != nil {
		return nil, fmt.Errorf("builtin common: %w", err)
	}
	dirs, err := vendorDirs(builtin)
	if err != nil {
		return nil, err
	}
	profiles := map[string]*Profile{}
	var order []string
	for _, d := range dirs {
		p, err := sc.loadProfileDir(builtin, d)
		if err != nil {
			return nil, fmt.Errorf("builtin vendor %s: %w", d, err)
		}
		if p.ID != d {
			return nil, fmt.Errorf("builtin vendor %s: id %q must equal directory name", d, p.ID)
		}
		p.Origin = "builtin"
		if err := compileProfile(p); err != nil {
			return nil, fmt.Errorf("builtin vendor %s: %w", d, err)
		}
		profiles[p.ID] = p
		order = append(order, p.ID)
	}
	if err := compileHighlight(common.Highlight, "common"); err != nil {
		return nil, fmt.Errorf("builtin common: %w", err)
	}
	if err := compileCommon(&common); err != nil {
		return nil, fmt.Errorf("builtin common: %w", err)
	}

	r := &Registry{manifest: man, builtinVersion: man.Version}
	overlay := opts.Overlay
	if overlay == nil && opts.Dir != "" {
		if st, err := os.Stat(opts.Dir); err == nil && st.IsDir() {
			overlay = os.DirFS(opts.Dir)
		}
	}
	if overlay != nil {
		r.warnings = applyOverlay(sc, overlay, opts, profiles, &order, &common, &r.manifest)
		for _, w := range r.warnings {
			log.Warn("vendor profile override rejected", "detail", w)
		}
	}
	r.build(profiles, order, common)
	log.Debug("vendor profiles loaded", "version", r.manifest.Version, "vendors", len(order), "warnings", len(r.warnings))
	return r, nil
}

// applyOverlay merges the runtime set into profiles. It returns warnings.
func applyOverlay(sc schemas, fsys fs.FS, opts Options, profiles map[string]*Profile, order *[]string, common *Common, man *Manifest) []string {
	var warns []string
	var oman *Manifest
	if exists(fsys, FileManifest) {
		raw, err := readLimited(fsys, FileManifest)
		if err == nil {
			m := new(Manifest)
			if err = sc.decodeBytes(FileManifest, FileManifest, raw, m); err == nil {
				err = verifySignature(fsys, raw, opts)
			}
			if err == nil {
				oman = m
			}
		}
		if err != nil {
			return []string{"runtime manifest: " + err.Error()}
		}
	} else if opts.RequireSigned {
		return []string{"runtime set rejected: signed manifest required"}
	}
	// checked verifies a runtime file against the manifest hashes (when listed).
	checked := func(name string) error {
		if oman == nil || len(oman.Files) == 0 {
			if opts.RequireSigned {
				return fmt.Errorf("%s: not covered by signed manifest", name)
			}
			return nil
		}
		want, ok := oman.Files[name]
		if !ok {
			return fmt.Errorf("%s: not listed in manifest", name)
		}
		b, err := readLimited(fsys, name)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != want {
			return fmt.Errorf("%s: sha256 mismatch", name)
		}
		return nil
	}

	if exists(fsys, FileCommon) {
		var c Common
		err := checked(FileCommon)
		if err == nil {
			err = sc.decode(fsys, FileCommon, FileCommon, &c)
		}
		if err == nil {
			err = compileHighlight(c.Highlight, "common")
		}
		if err == nil {
			err = compileCommon(&c)
		}
		if err != nil {
			warns = append(warns, "common: "+err.Error())
		} else {
			*common = c
		}
	}
	dirs, err := vendorDirs(fsys)
	if err != nil {
		return append(warns, "runtime dir: "+err.Error())
	}
	for _, d := range dirs {
		var files []string
		for _, f := range []string{FileProfile, FileCLI, FileRisk, FileHighlight, FileCapture} {
			if exists(fsys, path.Join(d, f)) {
				files = append(files, path.Join(d, f))
			}
		}
		if len(files) == 0 {
			continue
		}
		var verr error
		for _, f := range files {
			if verr = checked(f); verr != nil {
				break
			}
		}
		if verr != nil {
			warns = append(warns, "vendor "+d+": "+verr.Error())
			continue
		}
		p, err := overlayProfile(sc, fsys, d, profiles[d])
		if err != nil {
			warns = append(warns, "vendor "+d+": "+err.Error())
			continue
		}
		if _, ok := profiles[d]; !ok {
			if len(*order) >= maxVendors {
				warns = append(warns, "vendor "+d+": too many vendors")
				continue
			}
			*order = append(*order, d)
		}
		profiles[d] = p
	}
	if oman != nil {
		man.Version = oman.Version
		man.Description = oman.Description
		man.Files = oman.Files
	}
	return warns
}

func overlayProfile(sc schemas, fsys fs.FS, dir string, base *Profile) (*Profile, error) {
	var p *Profile
	switch {
	case exists(fsys, path.Join(dir, FileProfile)):
		p = new(Profile)
		if err := sc.decode(fsys, path.Join(dir, FileProfile), FileProfile, p); err != nil {
			return nil, err
		}
		if base != nil {
			p.CLI, p.Risk, p.Highlight, p.Capture = base.CLI, base.Risk, base.Highlight, base.Capture
		}
	case base != nil:
		cp := *base
		p = &cp
	default:
		return nil, fmt.Errorf("new vendor requires %s", FileProfile)
	}
	if p.ID != dir {
		return nil, fmt.Errorf("id %q must equal directory name", p.ID)
	}
	if err := sc.applyFiles(fsys, dir, p, base != nil); err != nil {
		return nil, err
	}
	p.Origin = "override"
	if err := compileProfile(p); err != nil {
		return nil, err
	}
	return p, nil
}

func verifySignature(fsys fs.FS, manifest []byte, opts Options) error {
	if !exists(fsys, FileSignature) {
		if opts.RequireSigned {
			return errors.New("signature required but manifest.sig missing")
		}
		return nil
	}
	if len(opts.PublicKeys) == 0 {
		if opts.RequireSigned {
			return errors.New("signature required but no public keys configured")
		}
		return nil
	}
	raw, err := readLimited(fsys, FileSignature)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		return fmt.Errorf("manifest.sig: %w", err)
	}
	for _, k := range opts.PublicKeys {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, manifest, sig) {
			return nil
		}
	}
	return errors.New("manifest signature does not verify")
}
