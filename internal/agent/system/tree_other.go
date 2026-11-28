//go:build !unix

package system

import (
	"errors"
	"io"
)

// ErrNotRegular is returned by OpenRegular for anything but a regular file.
var ErrNotRegular = errors.New("not a regular file")

// OpenRegular is not supported off unix (the agent runs on Linux only).
func (t OSTree) OpenRegular(string) (io.ReadCloser, int64, error) {
	return nil, 0, errors.New("OpenRegular: unsupported platform")
}

func freeBytes(string) (int64, error) { return 0, errors.New("statfs: unsupported platform") }
