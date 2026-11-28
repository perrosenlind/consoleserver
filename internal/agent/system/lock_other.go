//go:build !linux

package system

// lockHeld is a stub on non-Linux platforms (no dpkg): never held.
func lockHeld(string) (bool, error) { return false, nil }
