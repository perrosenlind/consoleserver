//go:build linux || darwin

package health

import "golang.org/x/sys/unix"

func statfs(path string) Storage {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return Storage{Path: path, Error: err.Error()}
	}
	bs := uint64(st.Bsize)
	total := uint64(st.Blocks) * bs
	free := uint64(st.Bavail) * bs
	used := total - uint64(st.Bfree)*bs
	s := Storage{Path: path, TotalBytes: total, FreeBytes: free}
	if used+free > 0 {
		s.UsedPct = float64(used) * 100 / float64(used+free)
	}
	return s
}
