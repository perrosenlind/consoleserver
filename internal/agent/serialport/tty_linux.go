//go:build linux

package serialport

import "golang.org/x/sys/unix"

const cmspar = unix.CMSPAR

// termios2 ioctls: unix.Termios on Linux has the termios2 layout
// (c_ispeed/c_ospeed), so TCGETS2/TCSETS2 support arbitrary baud via BOTHER.
func getTermios(fd int) (*unix.Termios, error) { return unix.IoctlGetTermios(fd, unix.TCGETS2) }

func setTermios(fd int, t *unix.Termios) error { return unix.IoctlSetTermios(fd, unix.TCSETS2, t) }

func setSpeed(t *unix.Termios, baud int) error {
	t.Cflag &^= unix.CBAUD | unix.CBAUD<<unix.IBSHIFT
	t.Cflag |= unix.BOTHER | unix.BOTHER<<unix.IBSHIFT
	t.Ispeed = uint32(baud)
	t.Ospeed = uint32(baud)
	return nil
}
