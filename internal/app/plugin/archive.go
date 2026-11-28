package plugin

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// ArchiveLimits bound plugin package extraction.
type ArchiveLimits struct {
	MaxArchiveBytes int64 // compressed upload size (default 64 MiB)
	MaxTotalBytes   int64 // sum of extracted file sizes (default 64 MiB)
	MaxFileBytes    int64 // largest single file (default 32 MiB)
	MaxFiles        int   // number of entries (default 512)
}

func (l ArchiveLimits) withDefaults() ArchiveLimits {
	if l.MaxArchiveBytes <= 0 {
		l.MaxArchiveBytes = 64 << 20
	}
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = 64 << 20
	}
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = 32 << 20
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = 512
	}
	return l
}

// ErrArchive marks a rejected archive.
var ErrArchive = errors.New("invalid plugin archive")

func archErr(f string, a ...any) error { return fmt.Errorf("%w: %s", ErrArchive, fmt.Sprintf(f, a...)) }

// Archive formats.
const (
	FormatTarGz = "tar.gz"
	FormatZip   = "zip"
)

// spool copies r into a temp file in dir, enforcing max bytes.
func spool(r io.Reader, dir string, max int64) (*os.File, int64, error) {
	f, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return nil, 0, err
	}
	n, err := io.Copy(f, io.LimitReader(r, max+1))
	if err == nil && n > max {
		err = archErr("archive exceeds %d bytes", max)
	}
	if err != nil {
		f.Close()
		os.Remove(f.Name())
		return nil, 0, err
	}
	return f, n, nil
}

// detectFormat sniffs gzip / zip magic numbers.
func detectFormat(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		return FormatTarGz
	case bytes.HasPrefix(head, []byte("PK\x03\x04")), bytes.HasPrefix(head, []byte("PK\x05\x06")):
		return FormatZip
	}
	return ""
}

// extractArchive extracts r (tar.gz or zip, sniffed) into the empty dir dest.
// Absolute paths, "..", symlinks, hardlinks, devices and oversize content are
// rejected. A single top-level directory wrapping plugin.yaml is stripped.
func extractArchive(r io.Reader, tmpDir, dest string, lim ArchiveLimits) error {
	lim = lim.withDefaults()
	f, n, err := spool(r, tmpDir, lim.MaxArchiveBytes)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	head := make([]byte, 4)
	if _, err := f.ReadAt(head, 0); err != nil {
		return archErr("archive too short")
	}
	x := &extractor{dest: dest, lim: lim}
	switch detectFormat(head) {
	case FormatTarGz:
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		err = x.tarGz(f)
	case FormatZip:
		err = x.zip(f, n)
	default:
		return archErr("unknown archive format (want .tar.gz or .zip)")
	}
	if err != nil {
		return err
	}
	return stripSingleDir(dest)
}

type extractor struct {
	dest  string
	lim   ArchiveLimits
	files int
	total int64
}

func (x *extractor) target(name string) (string, error) {
	name = strings.TrimPrefix(name, "./")
	name = strings.TrimSuffix(name, "/")
	if name == "" || name == "." {
		return "", nil
	}
	if err := checkRelPath(name); err != nil {
		return "", archErr("entry %q: %v", name, err)
	}
	x.files++
	if x.files > x.lim.MaxFiles {
		return "", archErr("more than %d entries", x.lim.MaxFiles)
	}
	return filepath.Join(x.dest, filepath.FromSlash(name)), nil
}

func (x *extractor) writeFile(p string, r io.Reader, size int64) error {
	if size > x.lim.MaxFileBytes {
		return archErr("file %s exceeds %d bytes", filepath.Base(p), x.lim.MaxFileBytes)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	out, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return archErr("duplicate entry %s", filepath.Base(p))
		}
		return err
	}
	remaining := x.lim.MaxTotalBytes - x.total
	limit := min(x.lim.MaxFileBytes, remaining)
	n, err := io.Copy(out, io.LimitReader(r, limit+1))
	cerr := out.Close()
	if err != nil {
		return err
	}
	if cerr != nil {
		return cerr
	}
	if n > limit {
		return archErr("extracted content exceeds limits")
	}
	x.total += n
	return nil
}

func (x *extractor) tarGz(r io.Reader) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return archErr("gzip: %v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return archErr("tar: %v", err)
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		p, err := x.target(h.Name)
		if err != nil {
			return err
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if p != "" {
				if err := os.MkdirAll(p, 0o750); err != nil {
					return err
				}
			}
		case tar.TypeReg:
			if p == "" {
				return archErr("file entry without name")
			}
			if err := x.writeFile(p, tr, h.Size); err != nil {
				return err
			}
		default:
			return archErr("entry %q: type %q not allowed (only files and directories)", h.Name, string(h.Typeflag))
		}
	}
}

func (x *extractor) zip(f *os.File, size int64) error {
	zr, err := zip.NewReader(f, size)
	if err != nil {
		return archErr("zip: %v", err)
	}
	for _, zf := range zr.File {
		p, err := x.target(zf.Name)
		if err != nil {
			return err
		}
		mode := zf.Mode()
		switch {
		case mode.IsDir():
			if p != "" {
				if err := os.MkdirAll(p, 0o750); err != nil {
					return err
				}
			}
		case mode.IsRegular():
			if p == "" {
				return archErr("file entry without name")
			}
			if zf.UncompressedSize64 > uint64(x.lim.MaxFileBytes) {
				return archErr("file %s exceeds %d bytes", zf.Name, x.lim.MaxFileBytes)
			}
			rc, err := zf.Open()
			if err != nil {
				return archErr("zip %s: %v", zf.Name, err)
			}
			err = x.writeFile(p, rc, int64(zf.UncompressedSize64))
			rc.Close()
			if err != nil {
				return err
			}
		default:
			return archErr("entry %q: mode %s not allowed (only files and directories)", zf.Name, mode)
		}
	}
	return nil
}

// stripSingleDir hoists the content of a sole top-level directory that
// contains plugin.yaml (archives created as "tar czf x.tgz myplugin/").
func stripSingleDir(dest string) error {
	if _, err := os.Stat(filepath.Join(dest, ManifestFile)); err == nil {
		return nil
	}
	ents, err := os.ReadDir(dest)
	if err != nil {
		return err
	}
	if len(ents) != 1 || !ents[0].IsDir() {
		return archErr("%s not found at archive root", ManifestFile)
	}
	inner := filepath.Join(dest, ents[0].Name())
	if _, err := os.Stat(filepath.Join(inner, ManifestFile)); err != nil {
		return archErr("%s not found at archive root", ManifestFile)
	}
	sub, err := os.ReadDir(inner)
	if err != nil {
		return err
	}
	tmp := filepath.Join(dest, ".strip-"+newID()[:8])
	if err := os.Rename(inner, tmp); err != nil {
		return err
	}
	for _, e := range sub {
		if err := os.Rename(filepath.Join(tmp, e.Name()), filepath.Join(dest, e.Name())); err != nil {
			return err
		}
	}
	return os.Remove(tmp)
}

// checkTree verifies a directory tree (e.g. a git checkout) against limits
// and rejects non-regular files.
func checkTree(dir string, lim ArchiveLimits) error {
	lim = lim.withDefaults()
	var files int
	var total int64
	return filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == dir {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		files++
		if files > lim.MaxFiles {
			return archErr("more than %d entries", lim.MaxFiles)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return archErr("entry %q: only regular files and directories allowed", path.Clean(filepath.ToSlash(rel)))
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Size() > lim.MaxFileBytes {
			return archErr("file %s exceeds %d bytes", rel, lim.MaxFileBytes)
		}
		total += info.Size()
		if total > lim.MaxTotalBytes {
			return archErr("content exceeds %d bytes", lim.MaxTotalBytes)
		}
		return nil
	})
}
