//go:build linux || darwin

package serialport

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type tty struct {
	f    *os.File
	name string
}

// Open opens path (O_NOCTTY|O_NONBLOCK), puts it in raw mode and applies s.
// The fd stays non-blocking and is registered with the Go poller, so a
// blocked Read is woken by Close.
func Open(path string, s contracts.SerialSettings) (Port, error) {
	if err := validate(s); err != nil {
		return nil, err
	}
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if _, err := getTermios(fd); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("serialport: %s is not a tty: %w", path, err)
	}
	// Exclusive mode: further opens by non-root fail with EBUSY.
	_ = unix.IoctlSetInt(fd, unix.TIOCEXCL, 0)
	t := &tty{f: os.NewFile(uintptr(fd), path), name: path}
	if err := t.Apply(s); err != nil {
		t.f.Close()
		return nil, err
	}
	return t, nil
}

func (t *tty) Name() string                { return t.name }
func (t *tty) Read(p []byte) (int, error)  { return t.f.Read(p) }
func (t *tty) Write(p []byte) (int, error) { return t.f.Write(p) }
func (t *tty) Close() error                { return t.f.Close() }

func (t *tty) control(fn func(fd int) error) error {
	rc, err := t.f.SyscallConn()
	if err != nil {
		return err
	}
	var ferr error
	if err := rc.Control(func(fd uintptr) { ferr = fn(int(fd)) }); err != nil {
		return err
	}
	return ferr
}

func (t *tty) Apply(s contracts.SerialSettings) error {
	if err := validate(s); err != nil {
		return err
	}
	return t.control(func(fd int) error {
		tio, err := getTermios(fd)
		if err != nil {
			return err
		}
		if err := configure(tio, s); err != nil {
			return err
		}
		return setTermios(fd, tio)
	})
}

// configure puts tio in raw mode and applies s (pure; testable everywhere
// the platform has termios).
func configure(tio *unix.Termios, s contracts.SerialSettings) error {
	tio.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR |
		unix.IGNCR | unix.ICRNL | unix.IXON | unix.IXOFF | unix.IXANY | unix.INPCK
	tio.Oflag &^= unix.OPOST
	tio.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	tio.Cflag &^= unix.CSIZE | unix.PARENB | unix.PARODD | unix.CSTOPB | unix.CRTSCTS | cmspar
	tio.Cflag |= unix.CREAD | unix.CLOCAL
	tio.Cc[unix.VMIN] = 1
	tio.Cc[unix.VTIME] = 0

	switch s.DataBits {
	case 5:
		tio.Cflag |= unix.CS5
	case 6:
		tio.Cflag |= unix.CS6
	case 7:
		tio.Cflag |= unix.CS7
	default:
		tio.Cflag |= unix.CS8
	}
	switch s.Parity {
	case contracts.ParityOdd:
		tio.Cflag |= unix.PARENB | unix.PARODD
	case contracts.ParityEven:
		tio.Cflag |= unix.PARENB
	case contracts.ParityMark, contracts.ParitySpace:
		if cmspar == 0 {
			return fmt.Errorf("%w: mark/space parity", ErrUnsupported)
		}
		tio.Cflag |= unix.PARENB | cmspar
		if s.Parity == contracts.ParityMark {
			tio.Cflag |= unix.PARODD
		}
	}
	if s.StopBits != 1 {
		tio.Cflag |= unix.CSTOPB
	}
	switch s.Flow {
	case contracts.FlowRTSCTS:
		tio.Cflag |= unix.CRTSCTS
	case contracts.FlowXONXOFF:
		tio.Iflag |= unix.IXON | unix.IXOFF
		tio.Cc[unix.VSTART] = 0x11
		tio.Cc[unix.VSTOP] = 0x13
	}
	return setSpeed(tio, s.Baud)
}

func (t *tty) Lines() (contracts.ModemLines, error) {
	var l contracts.ModemLines
	err := t.control(func(fd int) error {
		v, err := unix.IoctlGetInt(fd, unix.TIOCMGET)
		if err != nil {
			return err
		}
		l = lineBits(v, unix.TIOCM_DTR, unix.TIOCM_RTS, unix.TIOCM_CTS, unix.TIOCM_DSR, unix.TIOCM_CAR, unix.TIOCM_RNG)
		return nil
	})
	return l, err
}

func (t *tty) SetLines(dtr, rts bool) error {
	return t.control(func(fd int) error {
		v, err := unix.IoctlGetInt(fd, unix.TIOCMGET)
		if err != nil {
			return err
		}
		v = setLineBits(v, unix.TIOCM_DTR, unix.TIOCM_RTS, dtr, rts)
		return unix.IoctlSetPointerInt(fd, unix.TIOCMSET, v)
	})
}

func (t *tty) Break(d time.Duration) error {
	if err := t.control(func(fd int) error { return unix.IoctlSetInt(fd, unix.TIOCSBRK, 0) }); err != nil {
		return err
	}
	time.Sleep(d)
	return t.control(func(fd int) error { return unix.IoctlSetInt(fd, unix.TIOCCBRK, 0) })
}
