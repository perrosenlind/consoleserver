//go:build linux || darwin || freebsd

package storage

import "syscall"

func statfs(path string) (Usage, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return Usage{}, err
	}
	bs := uint64(st.Bsize)
	return Usage{
		Total: uint64(st.Blocks) * bs,
		Free:  uint64(st.Bfree) * bs,
		Avail: uint64(st.Bavail) * bs,
	}, nil
}
