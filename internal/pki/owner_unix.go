//go:build unix

package pki

import (
	"os"
	"syscall"
)

// geteuid is a seam for tests.
var geteuid = os.Geteuid

// chownLike gives files the owner and group of dir when running as root (no-op otherwise).
func chownLike(dir string, files ...string) error {
	if geteuid() != 0 {
		return nil
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	for _, f := range files {
		if err := os.Lchown(f, int(st.Uid), int(st.Gid)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
