package system

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
)

// Tree is the streaming filesystem seam used to stage update bundles (files
// of tens of MB that must not be read into memory on a Pi 3) and to append
// to the watchdog history. Paths are absolute host paths.
type Tree interface {
	ReadDir(path string) ([]string, error)
	// Lstat does not follow symlinks.
	Lstat(path string) (sys.FileInfo, error)
	Open(path string) (io.ReadCloser, error)
	// OpenRegular opens an existing regular file without following a
	// symlink in the last path component and without blocking on FIFOs, and
	// returns its size as seen on the open descriptor. Anything but a regular
	// file is refused. Used for files in directories the csd user can write.
	OpenRegular(path string) (io.ReadCloser, int64, error)
	// Create creates a new file exclusively (it must not exist) with perm.
	Create(path string, perm os.FileMode) (io.WriteCloser, error)
	MkdirAll(path string, perm os.FileMode) error
	Rename(oldpath, newpath string) error
	RemoveAll(path string) error
	// AppendFile appends data with O_APPEND (one write), creating the file
	// with perm if needed.
	AppendFile(path string, data []byte, perm os.FileMode) error
}

// OSTree is the real Tree. Root, when set, is prefixed to every path (tests).
type OSTree struct{ Root string }

func (t OSTree) p(path string) string {
	if t.Root == "" {
		return path
	}
	return filepath.Join(t.Root, path)
}

func (t OSTree) ReadDir(path string) ([]string, error) {
	ents, err := os.ReadDir(t.p(path))
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ents))
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out, nil
}

func (t OSTree) Lstat(path string) (sys.FileInfo, error) {
	fi, err := os.Lstat(t.p(path))
	if err != nil {
		return sys.FileInfo{}, err
	}
	return sys.FileInfo{Name: fi.Name(), Size: fi.Size(), Mode: fi.Mode(), ModTime: fi.ModTime(), IsDir: fi.IsDir()}, nil
}

func (t OSTree) Open(path string) (io.ReadCloser, error) { return os.Open(t.p(path)) }

func (t OSTree) Create(path string, perm os.FileMode) (io.WriteCloser, error) {
	f, err := os.OpenFile(t.p(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return nil, err
	}
	// The agent runs with UMask=0027; set the exact mode.
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return nil, err
	}
	return &syncCloser{f}, nil
}

// syncCloser fsyncs before closing so a staged file survives power loss.
type syncCloser struct{ *os.File }

func (s *syncCloser) Close() error {
	err := s.File.Sync()
	if cerr := s.File.Close(); err == nil {
		err = cerr
	}
	return err
}

func (t OSTree) MkdirAll(path string, perm os.FileMode) error { return os.MkdirAll(t.p(path), perm) }

func (t OSTree) Rename(oldpath, newpath string) error { return os.Rename(t.p(oldpath), t.p(newpath)) }

func (t OSTree) RemoveAll(path string) error {
	if t.p(path) == "/" {
		return errors.New("refusing to remove /")
	}
	return os.RemoveAll(t.p(path))
}

func (t OSTree) AppendFile(path string, data []byte, perm os.FileMode) error {
	full := t.p(path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(full, os.O_WRONLY|os.O_APPEND|os.O_CREATE, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
