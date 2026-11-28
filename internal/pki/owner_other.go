//go:build !unix

package pki

// chownLike is a no-op off unix.
func chownLike(string, ...string) error { return nil }
