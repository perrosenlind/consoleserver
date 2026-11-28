//go:build darwin

package serialport

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Development-only implementation (no CMSPAR, standard baud rates only).
const cmspar = 0

func getTermios(fd int) (*unix.Termios, error) { return unix.IoctlGetTermios(fd, unix.TIOCGETA) }

func setTermios(fd int, t *unix.Termios) error { return unix.IoctlSetTermios(fd, unix.TIOCSETA, t) }

var stdBauds = map[int]bool{
	50: true, 75: true, 110: true, 134: true, 150: true, 200: true, 300: true, 600: true,
	1200: true, 1800: true, 2400: true, 4800: true, 9600: true, 19200: true, 38400: true,
	57600: true, 115200: true, 230400: true,
}

func setSpeed(t *unix.Termios, baud int) error {
	if !stdBauds[baud] {
		return fmt.Errorf("%w: baud %d on darwin", ErrUnsupported, baud)
	}
	t.Ispeed = uint64(baud)
	t.Ospeed = uint64(baud)
	return nil
}
