package update

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/bundle"
)

// Vendor profile layout below Config.VendorDir:
//
//	releases/<version>/...   one extracted profile set per version (<vendor>/<file>.yaml, manifest.yaml,
//	                         manifest.sig, laid out like the built-in vendor-profiles)
//	current -> releases/<v>  the set the vendor store loads (vendor.Options.Dir = VendorDir/current)
//
// Only current and the previous release are retained.

// Limits for an extracted vendor profile set.
const (
	maxVendorFiles     = 4096
	maxVendorFileBytes = 8 << 20
	maxVendorBytes     = 64 << 20
)

func (s *Service) vendorCurrent() string {
	if s.cfg.VendorDir == "" {
		return ""
	}
	t, err := os.Readlink(filepath.Join(s.cfg.VendorDir, "current"))
	if err != nil {
		return ""
	}
	return filepath.Base(t)
}

func (s *Service) installVendor(bundlePath string, ts *bundle.TrustStore, t bundle.Target, version string) (string, error) {
	if s.cfg.VendorDir == "" {
		return "", errors.New("vendor profile directory not configured")
	}
	if strings.ContainsAny(version, "/\\") || version == "" || version[0] == '.' {
		return "", fmt.Errorf("invalid vendor profile version %q", version)
	}
	rel := filepath.Join(s.cfg.VendorDir, "releases")
	if err := os.MkdirAll(rel, 0o750); err != nil {
		return "", err
	}
	payload, err := s.extractTemp(bundlePath, ts, t)
	if err != nil {
		return "", err
	}
	defer os.Remove(payload)
	tmp, err := os.MkdirTemp(rel, ".tmp-"+version+"-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	if err := extractTree(payload, tmp); err != nil {
		return "", err
	}
	dst := filepath.Join(rel, version)
	prev := s.vendorCurrent()
	if err := os.RemoveAll(dst); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return "", err
	}
	link := filepath.Join(s.cfg.VendorDir, "current")
	if err := switchLink(link, filepath.Join("releases", version)); err != nil {
		return "", err
	}
	if s.cfg.Reload != nil {
		if err := s.cfg.Reload(); err != nil {
			// Revert to the previous set and reload it again.
			if prev != "" {
				_ = switchLink(link, filepath.Join("releases", prev))
			} else {
				_ = os.Remove(link)
			}
			_ = s.cfg.Reload()
			os.RemoveAll(dst)
			return "", fmt.Errorf("vendor profiles %s rejected on reload (reverted): %w", version, err)
		}
	}
	s.pruneVendor(version, prev)
	return "active: " + version, nil
}

func (s *Service) pruneVendor(keep ...string) {
	rel := filepath.Join(s.cfg.VendorDir, "releases")
	ents, err := os.ReadDir(rel)
	if err != nil {
		return
	}
	for _, e := range ents {
		name := e.Name()
		kept := strings.HasPrefix(name, ".")
		for _, k := range keep {
			kept = kept || (k != "" && k == name)
		}
		if !kept {
			os.RemoveAll(filepath.Join(rel, name))
		}
	}
}

// switchLink atomically points link at target (relative), replacing any existing link.
func switchLink(link, target string) error {
	tmp := link + ".tmp"
	os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, link); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// extractTree extracts a tar or tar.gz file into dir. Only regular files and directories with
// clean relative names are allowed; sizes and counts are bounded.
func extractTree(src, dir string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReader(f)
	var r io.Reader = br
	if magic, _ := br.Peek(2); len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return err
		}
		defer gz.Close()
		r = gz
	}
	tr := tar.NewReader(r)
	var files int
	var total int64
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("vendor profiles archive: %w", err)
		}
		name := strings.TrimPrefix(h.Name, "./")
		if name == "" || name == "." {
			continue
		}
		clean := path.Clean(name)
		if path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(name, "\\") {
			return fmt.Errorf("vendor profiles archive: unsafe path %q", h.Name)
		}
		dst := filepath.Join(dir, filepath.FromSlash(clean))
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dst, 0o750); err != nil {
				return err
			}
		case tar.TypeReg:
			files++
			total += h.Size
			if files > maxVendorFiles || h.Size > maxVendorFileBytes || total > maxVendorBytes {
				return errors.New("vendor profiles archive exceeds size limits")
			}
			if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
				return err
			}
			out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
			if err != nil {
				return err
			}
			_, err = io.Copy(out, io.LimitReader(tr, h.Size))
			if cerr := out.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		default:
			return fmt.Errorf("vendor profiles archive: %q is not a regular file or directory", h.Name)
		}
	}
	if files == 0 {
		return errors.New("vendor profiles archive is empty")
	}
	return nil
}
