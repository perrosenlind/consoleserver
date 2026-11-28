//go:build unix

package system

import "golang.org/x/sys/unix"

// freeBytes reports the bytes available to unprivileged users on the filesystem holding path.
func freeBytes(path string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}
