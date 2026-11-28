//go:build linux

package system

import (
	"errors"
	"os"
	"syscall"
)

// lockHeld reports whether another process holds a POSIX (fcntl) lock on
// path, as dpkg and apt do on /var/lib/dpkg/lock-frontend and friends. The
// file is opened read-only (it lives on a read-only mount inside the agent
// sandbox); F_GETLK only tests and never takes the lock.
func lockHeld(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer f.Close()
	lk := syscall.Flock_t{Type: syscall.F_WRLCK, Whence: 0, Start: 0, Len: 0}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &lk); err != nil {
		return false, err
	}
	return lk.Type != syscall.F_UNLCK, nil
}
