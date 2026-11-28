//go:build unix

package system

import (
	"errors"
	"io"
	"os"
	"syscall"
)

// ErrNotRegular is returned by OpenRegular for symlinks, FIFOs, devices and directories.
var ErrNotRegular = errors.New("not a regular file")

func (t OSTree) OpenRegular(path string) (io.ReadCloser, int64, error) {
	f, err := os.OpenFile(t.p(path), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, 0, ErrNotRegular
		}
		return nil, 0, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, 0, ErrNotRegular
	}
	return f, fi.Size(), nil
}
