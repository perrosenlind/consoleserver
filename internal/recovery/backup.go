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

// Backups are the installer's tar.gz archives of /etc/csd and /var/lib/csd/db
// (installer/install.sh backup_state), member names "etc/csd/..." and "var/lib/csd/db/...".

// Backup is one archive in the backups directory.
type Backup struct {
	Name    string
	Size    int64
	ModTime time.Time
}

var backupNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\.tar\.gz$`)

// Restore limits.
const (
	maxRestoreEntries = 10000
	maxRestoreBytes   = 4 << 30
)

// ListBackups returns the archives, newest first.
func (s *Server) ListBackups() ([]Backup, error) {
	ents, err := os.ReadDir(s.opt.backupsDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Backup
	for _, e := range ents {
		if !e.Type().IsRegular() || !backupNameRE.MatchString(e.Name()) {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, Backup{Name: e.Name(), Size: fi.Size(), ModTime: fi.ModTime()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModTime.After(out[j].ModTime) })
	return out, nil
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

// Restore validates the named backup, saves the current state as pre-restore-<ts>.tar.gz, stops
// the DB writers, replaces the DB directory and config files, and starts the stack again.
func (s *Server) Restore(ctx context.Context, name string) (string, error) {
	if !backupNameRE.MatchString(name) {
		return "", fmt.Errorf("invalid backup name %q", name)
	}
	file := filepath.Join(s.opt.backupsDir(), name)
	if fi, err := os.Lstat(file); err != nil || !fi.Mode().IsRegular() {
		return "", fmt.Errorf("backup %q not found", name)
	}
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
