package recovery

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// App configuration archive layout and limits (internal/app/backup; mirrored here because the
// recovery binary must not depend on the app).
const (
	appManifest     = "manifest.json"
	appSectionsDir  = "sections/"
	appSecrets      = "secrets/secrets.sealed.json"
	appMaxArchive   = 256 << 20
	appMaxEntry     = 64 << 20
	appMaxTotal     = 256 << 20
	appMaxEntries   = 256
	appMaxFormatVer = 1

	// PendingRestore is where csd-app picks up an archive to import on start (relative to the
	// state dir). PendingRestoreMeta describes it.
	PendingRestore     = "app/restore/pending.zip"
	PendingRestoreMeta = "app/restore/pending.json"
)

var appSectionRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// appArchive is a validated app backup.
type appArchive struct {
	manifest map[string]json.RawMessage // kept verbatim, rewritten without secrets
	sections []string
	secrets  bool
}

// PendingMeta is written next to the staged archive for csd-app.
type PendingMeta struct {
	Source         string    `json:"source"` // "<source>/<name>" as listed by recovery
	StagedAt       time.Time `json:"staged_at"`
	Sections       []string  `json:"sections"`
	SecretsSkipped bool      `json:"secrets_skipped"` // the archive held sealed secrets that were removed
	Mode           string    `json:"mode"`            // import mode csd-app must use: "replace"
}

func appEntryKind(name string) string {
	if name == "" || strings.ContainsAny(name, "\\\x00") || path.IsAbs(name) || path.Clean(name) != name {
		return ""
	}
	switch {
	case name == appManifest:
		return "manifest"
	case name == appSecrets:
		return "secrets"
	case strings.HasPrefix(name, appSectionsDir) && strings.HasSuffix(name, ".json"):
		if appSectionRE.MatchString(strings.TrimSuffix(strings.TrimPrefix(name, appSectionsDir), ".json")) {
			return "section"
		}
	}
	return ""
}

// validateAppZIP checks an app backup the way internal/app/backup does before import: fixed
// layout, bounded sizes, every entry's sha256 against the manifest, manifest consistency.
func validateAppZIP(file string) (*appArchive, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > appMaxArchive {
		return nil, errors.New("app backup is larger than 256 MiB")
	}
	zr, err := zip.NewReader(f, fi.Size())
	if err != nil {
		return nil, fmt.Errorf("not an app backup archive: %w", err)
	}
	if len(zr.File) > appMaxEntries {
		return nil, errors.New("app backup has too many entries")
	}
	sums := map[string]string{}
	var manifestRaw []byte
	var sections []string
	secrets := false
	var total int64
	for _, zf := range zr.File {
		kind := appEntryKind(zf.Name)
		if kind == "" || zf.FileInfo().IsDir() {
			return nil, fmt.Errorf("app backup has an unexpected entry %q", zf.Name)
		}
		if _, dup := sums[zf.Name]; dup {
			return nil, fmt.Errorf("app backup has a duplicate entry %q", zf.Name)
		}
		rc, err := zf.Open()
		if err != nil {
			return nil, fmt.Errorf("app backup entry %q: %w", zf.Name, err)
		}
		h := sha256.New()
		var w io.Writer = h
		var mb strings.Builder
		if kind == "manifest" {
			w = io.MultiWriter(h, &mb)
		}
		n, err := io.Copy(w, io.LimitReader(rc, appMaxEntry+1))
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("app backup entry %q: %w", zf.Name, err)
		}
		if n > appMaxEntry {
			return nil, fmt.Errorf("app backup entry %q is too large", zf.Name)
		}
		if total += n; total > appMaxTotal {
			return nil, errors.New("app backup content is too large")
		}
		sums[zf.Name] = "sha256:" + hex.EncodeToString(h.Sum(nil))
		switch kind {
		case "manifest":
			manifestRaw = []byte(mb.String())
		case "secrets":
			secrets = true
		case "section":
			sections = append(sections, strings.TrimSuffix(strings.TrimPrefix(zf.Name, appSectionsDir), ".json"))
		}
	}
	if manifestRaw == nil {
		return nil, errors.New("app backup has no manifest.json")
	}
	var m struct {
		FormatVersion   int               `json:"format_version"`
		Sections        []string          `json:"sections"`
		SecretsIncluded bool              `json:"secrets_included"`
		Checksums       map[string]string `json:"checksums"`
	}
	raw := map[string]json.RawMessage{}
	if err := json.Unmarshal(manifestRaw, &m); err != nil {
		return nil, fmt.Errorf("app backup manifest: %w", err)
	}
	_ = json.Unmarshal(manifestRaw, &raw)
	if m.FormatVersion < 1 || m.FormatVersion > appMaxFormatVer {
		return nil, fmt.Errorf("app backup format_version %d is not supported", m.FormatVersion)
	}
	for name, got := range sums {
		if name == appManifest {
			continue
		}
		if want, ok := m.Checksums[name]; !ok || want != got {
			return nil, fmt.Errorf("app backup checksum mismatch for %q", name)
		}
	}
	for name := range m.Checksums {
		if _, ok := sums[name]; !ok {
			return nil, fmt.Errorf("app backup manifest lists missing entry %q", name)
		}
	}
	listed := map[string]bool{}
	for _, n := range m.Sections {
		listed[n] = true
	}
	if len(listed) != len(m.Sections) || len(listed) != len(sections) {
		return nil, errors.New("app backup sections do not match the manifest")
	}
	for _, n := range sections {
		if !listed[n] {
			return nil, errors.New("app backup sections do not match the manifest")
		}
	}
	if m.SecretsIncluded != secrets {
		return nil, errors.New("app backup secrets_included does not match the archive")
	}
	return &appArchive{manifest: raw, sections: m.Sections, secrets: secrets}, nil
}

// copyLimited copies src to a new root-only file dst (at most limit bytes).
func copyLimited(src, dst string, limit int64) error {
	in, err := openNoFollow(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(in, limit+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > limit {
		err = errors.New("backup is too large")
	}
	return err
}

// writeWithoutSecrets writes the validated archive src to dst without the sealed secrets entry
// and with a manifest that no longer references it.
func writeWithoutSecrets(src, dst string, a *appArchive) error {
	zr, err := zip.OpenReader(src)
	if err != nil {
		return err
	}
	defer zr.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	zw := zip.NewWriter(out)
	werr := func() error {
		for _, zf := range zr.File {
			if zf.Name == appSecrets || zf.Name == appManifest {
				continue
			}
			w, err := zw.CreateHeader(&zip.FileHeader{Name: zf.Name, Method: zip.Deflate, Modified: zf.Modified})
			if err != nil {
				return err
			}
			rc, err := zf.Open()
			if err != nil {
				return err
			}
			_, err = io.Copy(w, io.LimitReader(rc, appMaxEntry))
			rc.Close()
			if err != nil {
				return err
			}
		}
		m := a.manifest
		if a.secrets {
			var sums map[string]string
			_ = json.Unmarshal(m["checksums"], &sums)
			delete(sums, appSecrets)
			m["checksums"], _ = json.Marshal(sums)
			m["secrets_included"] = json.RawMessage("false")
			delete(m, "secrets_encryption")
		}
		mb, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return err
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: appManifest, Method: zip.Deflate, Modified: time.Now().UTC()})
		if err != nil {
			return err
		}
		_, err = w.Write(mb)
		return err
	}()
	if cerr := zw.Close(); werr == nil {
		werr = cerr
	}
	if cerr := out.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// chownToDir gives files the owner of dir (root only; csd-app must read what recovery writes).
func chownToDir(dir string, files ...string) {
	if os.Geteuid() != 0 {
		return
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		for _, f := range files {
			_ = os.Lchown(f, int(st.Uid), int(st.Gid))
		}
	}
}

// restoreZIP validates an app backup from a root-only copy (the source dir is writable by csd),
// saves the current state as pre-restore-<ts>.tar.gz, stages the archive without sealed secrets
// as <state>/app/restore/pending.zip (+ pending.json) for csd-app and restarts csd-app, which
// imports it (mode replace) on start.
func (s *Server) restoreZIP(ctx context.Context, file, id string) (string, error) {
	work := s.opt.recoveryDir()
	if err := os.MkdirAll(work, 0o700); err != nil {
		return "", err
	}
	tmp := filepath.Join(work, ".restore-"+s.opt.Now().UTC().Format("20060102T150405.000000000Z")+".zip")
	defer os.Remove(tmp)
	if err := copyLimited(file, tmp, appMaxArchive); err != nil {
		return "", fmt.Errorf("copying %s: %w", id, err)
	}
	a, err := validateAppZIP(tmp)
	if err != nil {
		return "", err
	}
	pre, err := s.createBackup("pre-restore")
	if err != nil {
		return "", fmt.Errorf("saving the current state first failed: %w", err)
	}
	appDir := s.opt.path(filepath.Join(s.opt.StateDir, "app"))
	dst := s.opt.path(filepath.Join(s.opt.StateDir, PendingRestore))
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return "", err
	}
	// app/ is owned by csd: refuse symlinked directories, and create every
	// file exclusively (O_EXCL does not follow a planted symlink), so this
	// root process never writes through a link.
	for _, d := range []string{appDir, filepath.Dir(dst)} {
		if fi, err := os.Lstat(d); err != nil || !fi.IsDir() {
			return "", fmt.Errorf("%s is not a directory (symlinks are refused)", d)
		}
	}
	chownToDir(appDir, filepath.Dir(dst))
	staging := dst + ".tmp"
	_ = os.Remove(staging)
	if err := writeWithoutSecrets(tmp, staging, a); err != nil {
		os.Remove(staging)
		return "", fmt.Errorf("staging %s: %w", id, err)
	}
	meta, _ := json.MarshalIndent(PendingMeta{Source: id, StagedAt: s.opt.Now().UTC(), Sections: a.sections, SecretsSkipped: a.secrets, Mode: "replace"}, "", "  ")
	metaPath := s.opt.path(filepath.Join(s.opt.StateDir, PendingRestoreMeta))
	_ = os.Remove(metaPath + ".tmp")
	if err := writeExclusive(metaPath+".tmp", append(meta, '\n')); err != nil {
		os.Remove(staging)
		return "", err
	}
	chownToDir(appDir, staging, metaPath+".tmp")
	if err := os.Rename(metaPath+".tmp", metaPath); err != nil {
		return "", err
	}
	if err := os.Rename(staging, dst); err != nil {
		return "", err
	}
	msg := fmt.Sprintf("staged %d configuration sections from %s for import by csd-app (replace mode); previous state saved as %s",
		len(a.sections), id, filepath.Base(pre))
	if a.secrets {
		msg += "; the archive's sealed secrets were NOT restored: import them in the web UI (Settings, Backup) with the export passphrase"
	}
	if out, err := s.opt.Runner.Run(ctx, "systemctl", "--no-block", "restart", "csd-app.service"); err != nil {
		msg += "; restarting csd-app failed: " + err.Error() + " " + strings.TrimSpace(string(out))
	}
	return msg, nil
}

// openNoFollow opens a regular file without following a symlink in the last component and
// without blocking on a FIFO.
func openNoFollow(p string) (*os.File, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.New(p + " is not a regular file")
	}
	return f, nil
}

// writeExclusive creates p (which must not exist; a symlink counts as existing) with mode 0600.
func writeExclusive(p string, data []byte) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
