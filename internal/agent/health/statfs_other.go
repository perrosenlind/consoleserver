//go:build !linux && !darwin

package health

func statfs(path string) Storage {
	return Storage{Path: path, Error: "statfs not supported on this platform"}
}
