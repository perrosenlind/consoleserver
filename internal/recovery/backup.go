package recovery

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Two backup formats exist (docs/13 §7.3):
//   - installer archives: tar.gz of /etc/csd and /var/lib/csd/db (installer/install.sh
//     backup_state and this package's pre-restore copies), member names "etc/csd/..." and
//     "var/lib/csd/db/...". They are restored by replacing files, as root, so they are accepted
//     only from the root-only /var/lib/csd/backups.
//   - app configuration archives: ZIP of the app's backup service (internal/app/backup:
//     manifest.json, sections/<name>.json, optional secrets/secrets.sealed.json), from
//     /var/lib/csd/app/backups or the update service's /var/lib/csd/updates/backups. Recovery has
//     no section code, so it validates the archive, strips the sealed secrets and hands it to
//     csd-app as <state>/app/restore/pending.zip, which the app imports on its next start.

// Backup sources (fixed set; the UI identifies a backup as "<source>/<name>").
const (
	SourceSystem  = "system"  // <state>/backups, root-only
	SourceApp     = "app"     // <state>/app/backups, csd-owned
	SourceUpdates = "updates" // <state>/updates/backups, csd-owned
)

// Backup formats.
const (
	FormatTarGz = "tar.gz"
	FormatZIP   = "zip"
)

// Backup is one archive in a backups directory.
type Backup struct {
	Source  string
	Name    string
	Format  string // by extension; Restore checks the content
	Size    int64
	ModTime time.Time
}

// ID is the value the restore form posts ("<source>/<name>").
func (b Backup) ID() string { return b.Source + "/" + b.Name }

var backupNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\.(tar\.gz|zip)$`)

// Restore limits.
const (
	maxRestoreEntries = 10000
	maxRestoreBytes   = 4 << 30
)

type backupSource struct {
	id, dir string
	tarOK   bool // installer tar.gz archives may be restored from here (root-only dir)
}

func (s *Server) backupSources() []backupSource {
	return []backupSource{
		{SourceSystem, s.opt.backupsDir(), true},
		{SourceApp, s.opt.path(filepath.Join(s.opt.StateDir, "app", "backups")), false},
		{SourceUpdates, s.opt.path(filepath.Join(s.opt.StateDir, "updates", "backups")), false},
	}
}

func (s *Server) source(id string) (backupSource, bool) {
	for _, src := range s.backupSources() {
		if src.id == id {
			return src, true
		}
	}
	return backupSource{}, false
}

// ListBackups returns the archives of every source, newest first. A missing
// directory is skipped; an unreadable one is an error.
func (s *Server) ListBackups() ([]Backup, error) {
	var out []Backup
	var errs []error
	for _, src := range s.backupSources() {
		ents, err := os.ReadDir(src.dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, e := range ents {
			if !e.Type().IsRegular() || !backupNameRE.MatchString(e.Name()) {
				continue
			}
			format := FormatZIP
			if strings.HasSuffix(e.Name(), ".tar.gz") {
				if !src.tarOK {
					continue // never offered: see the package comment
				}
				format = FormatTarGz
			}
			fi, err := e.Info()
			if err != nil {
				continue
			}
			out = append(out, Backup{Source: src.id, Name: e.Name(), Format: format, Size: fi.Size(), ModTime: fi.ModTime()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModTime.After(out[j].ModTime) })
	return out, errors.Join(errs...)
}

// allowedRestorePrefixes are the only trees a backup may write (relative to /).
func (s *Server) allowedRestorePrefixes() []string {
	return []string{strings.TrimPrefix(s.opt.ConfDir, "/") + "/", strings.TrimPrefix(path.Join(s.opt.StateDir, "db"), "/") + "/"}
}

// walkBackup validates (and, when extract is true, extracts below root) every member.
func (s *Server) walkBackup(file string, extract bool) (int, error) {
	f, err := os.Open(file)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return 0, fmt.Errorf("backup is not gzip: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	prefixes := s.allowedRestorePrefixes()
	var n int
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return n, nil
		}
		if err != nil {
			return n, fmt.Errorf("backup archive: %w", err)
		}
		name := strings.TrimPrefix(h.Name, "./")
		clean := path.Clean(name)
		if path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") {
			return n, fmt.Errorf("backup archive: unsafe path %q", h.Name)
		}
		allowed, ancestor := false, false
		for _, p := range prefixes {
			if strings.HasPrefix(clean+"/", p) {
				allowed = true
			} else if strings.HasPrefix(p, clean+"/") {
				ancestor = true
			}
		}
		if ancestor && !allowed && h.Typeflag == tar.TypeDir {
			continue // e.g. "etc/" or "var/lib/": never touch the parents
		}
		if !allowed {
			return n, fmt.Errorf("backup archive: %q is outside %v", h.Name, prefixes)
		}
		n++
		total += h.Size
		if n > maxRestoreEntries || total > maxRestoreBytes {
			return n, errors.New("backup archive exceeds restore limits")
		}
		dst := s.opt.path("/" + clean)
		mode := fs.FileMode(h.Mode).Perm()
		switch h.Typeflag {
		case tar.TypeDir:
			if extract {
				if err := os.MkdirAll(dst, 0o750); err != nil {
					return n, err
				}
				_ = os.Chmod(dst, mode)
				s.chown(dst, h)
			}
		case tar.TypeReg:
			if !extract {
				if _, err := io.Copy(io.Discard, tr); err != nil {
					return n, err
				}
				continue
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
				return n, err
			}
			tmp, err := os.CreateTemp(filepath.Dir(dst), ".restore-*")
			if err != nil {
				return n, err
			}
			_, err = io.Copy(tmp, tr)
			if err == nil {
				err = tmp.Chmod(mode)
			}
			if cerr := tmp.Close(); err == nil {
				err = cerr
			}
			if err == nil {
				s.chown(tmp.Name(), h)
				err = os.Rename(tmp.Name(), dst)
			}
			if err != nil {
				os.Remove(tmp.Name())
				return n, err
			}
		default:
			return n, fmt.Errorf("backup archive: %q is not a regular file or directory", h.Name)
		}
	}
}

func (s *Server) chown(p string, h *tar.Header) {
	if os.Geteuid() == 0 {
		_ = os.Lchown(p, h.Uid, h.Gid)
	}
}

// createBackup writes a tar.gz of the config dir and the DB dir (like the installer).
func (s *Server) createBackup(kind string) (string, error) {
	dir := s.opt.backupsDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	stamp := kind + "-" + s.opt.Now().UTC().Format("20060102T150405Z")
	name := filepath.Join(dir, stamp+".tar.gz")
	for i := 1; ; i++ { // never overwrite an existing backup (same second)
		if _, err := os.Lstat(name); errors.Is(err, fs.ErrNotExist) {
			break
		}
		name = filepath.Join(dir, fmt.Sprintf("%s-%d.tar.gz", stamp, i))
	}
	tmp, err := os.CreateTemp(dir, ".backup-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	gz := gzip.NewWriter(tmp)
	tw := tar.NewWriter(gz)
	root := s.opt.path("/")
	for _, rel := range []string{strings.TrimPrefix(s.opt.ConfDir, "/"), strings.TrimPrefix(path.Join(s.opt.StateDir, "db"), "/")} {
		base := filepath.Join(root, filepath.FromSlash(rel))
		err := filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) {
					return nil
				}
				return err
			}
			if !d.IsDir() && !d.Type().IsRegular() {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			r, _ := filepath.Rel(root, p)
			h, err := tar.FileInfoHeader(fi, "")
			if err != nil {
				return err
			}
			h.Name = filepath.ToSlash(r)
			if d.IsDir() {
				h.Name += "/"
			}
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			_, err = io.Copy(tw, io.LimitReader(f, h.Size))
			f.Close()
			return err
		})
		if err != nil {
			tmp.Close()
			return "", err
		}
	}
	if err := tw.Close(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := gz.Close(); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return name, os.Rename(tmp.Name(), name)
}

// Restore restores the backup id ("<source>/<name>"; a bare name means the system source).
// The format is detected from the content: installer tar.gz archives (system source only) replace
// /etc/csd and the DB (restoreTar); app ZIP archives are validated and staged for csd-app
// (restoreZIP).
func (s *Server) Restore(ctx context.Context, id string) (string, error) {
	srcID, name, ok := strings.Cut(id, "/")
	if !ok {
		srcID, name = SourceSystem, id
	}
	src, ok := s.source(srcID)
	if !ok || !backupNameRE.MatchString(name) {
		return "", fmt.Errorf("invalid backup %q", id)
	}
	file := filepath.Join(src.dir, name)
	if fi, err := os.Lstat(file); err != nil || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("backup %q not found", id)
	}
	switch sniff(file) {
	case FormatTarGz:
		if !src.tarOK {
			return "", fmt.Errorf("%s: installer archives are restored only from %s (this directory is writable by the csd user)", id, s.opt.backupsDir())
		}
		return s.restoreTar(ctx, file, name)
	case FormatZIP:
		return s.restoreZIP(ctx, file, id)
	}
	return "", fmt.Errorf("%s is neither an installer tar.gz nor an app ZIP backup", id)
}

// sniff detects the archive format from the first bytes.
func sniff(file string) string {
	f, err := openNoFollow(file)
	if err != nil {
		return ""
	}
	defer f.Close()
	b := make([]byte, 4)
	n, _ := io.ReadFull(f, b)
	switch {
	case n >= 2 && b[0] == 0x1f && b[1] == 0x8b:
		return FormatTarGz
	case n == 4 && string(b) == "PK\x03\x04":
		return FormatZIP
	}
	return ""
}

// restoreTar validates an installer archive, saves the current state as pre-restore-<ts>.tar.gz,
// stops the DB writers, replaces the DB directory and config files, and starts the stack again.
func (s *Server) restoreTar(ctx context.Context, file, name string) (string, error) {
	if _, err := s.walkBackup(file, false); err != nil {
		return "", err
	}
	pre, err := s.createBackup("pre-restore")
	if err != nil {
		return "", fmt.Errorf("saving the current state first failed: %w", err)
	}
	r := s.opt.Runner
	if out, err := r.Run(ctx, "systemctl", "stop", "csd-app.service", "csd-broker.service"); err != nil {
		return "", fmt.Errorf("stopping csd-app/csd-broker: %w: %s", err, strings.TrimSpace(string(out)))
	}
	db := s.opt.path(path.Join(s.opt.StateDir, "db"))
	if ents, err := os.ReadDir(db); err == nil {
		for _, e := range ents {
			if err := os.RemoveAll(filepath.Join(db, e.Name())); err != nil {
				return "", err
			}
		}
	}
	n, err := s.walkBackup(file, true)
	if err != nil {
		return "", fmt.Errorf("restore failed after %d entries (the previous state is in %s): %w", n, filepath.Base(pre), err)
	}
	msg := fmt.Sprintf("restored %d entries from %s; previous state saved as %s", n, name, filepath.Base(pre))
	if out, err := r.Run(ctx, "systemctl", "--no-block", "start", "csd.target"); err != nil {
		msg += "; starting csd.target failed: " + err.Error() + " " + strings.TrimSpace(string(out))
	}
	return msg, nil
}
