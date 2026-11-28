//go:build linux || darwin

package serialport

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestConfigure(t *testing.T) {
	cases := []struct {
		name  string
		s     contracts.SerialSettings
		set   uint64 // cflag bits that must be set
		clear uint64 // cflag bits that must be clear
		iset  uint64
	}{
		{"8N1", contracts.SerialSettings{Baud: 9600, DataBits: 8, Parity: "none", StopBits: 1, Flow: "none"},
			unix.CS8 | unix.CREAD | unix.CLOCAL, unix.PARENB | unix.CSTOPB | unix.CRTSCTS, 0},
		{"7E2", contracts.SerialSettings{Baud: 19200, DataBits: 7, Parity: "even", StopBits: 2, Flow: "rtscts"},
			unix.CS7 | unix.PARENB | unix.CSTOPB | unix.CRTSCTS, unix.PARODD, 0},
		{"5O1.5", contracts.SerialSettings{Baud: 9600, DataBits: 5, Parity: "odd", StopBits: 1.5, Flow: "xonxoff"},
			unix.PARENB | unix.PARODD | unix.CSTOPB, unix.CRTSCTS, unix.IXON | unix.IXOFF},
		{"6N1", contracts.SerialSettings{Baud: 9600, DataBits: 6, Parity: "none", StopBits: 1, Flow: "none"},
			unix.CS6, unix.PARENB, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tio := &unix.Termios{Lflag: unix.ICANON | unix.ECHO, Oflag: unix.OPOST, Iflag: unix.ICRNL, Cflag: unix.CSIZE}
			if err := configure(tio, c.s); err != nil {
				t.Fatal(err)
			}
			cf := uint64(tio.Cflag)
			if cf&unix.CSIZE != c.set&unix.CSIZE && c.set&unix.CSIZE != 0 {
				t.Fatalf("csize %x", cf&unix.CSIZE)
			}
			if cf&(c.set&^unix.CSIZE) != c.set&^unix.CSIZE {
				t.Fatalf("cflag %x missing %x", cf, c.set)
			}
			if cf&c.clear != 0 {
				t.Fatalf("cflag %x has %x", cf, c.clear)
			}
			if uint64(tio.Iflag)&c.iset != c.iset || uint64(tio.Iflag)&unix.ICRNL != 0 {
				t.Fatalf("iflag %x", tio.Iflag)
			}
			if tio.Lflag&(unix.ICANON|unix.ECHO) != 0 || tio.Oflag&unix.OPOST != 0 {
				t.Fatal("not raw")
			}
			if tio.Cc[unix.VMIN] != 1 || tio.Cc[unix.VTIME] != 0 {
				t.Fatal("vmin/vtime")
			}
			if int(tio.Ospeed) != c.s.Baud || int(tio.Ispeed) != c.s.Baud {
				t.Fatalf("speed %d/%d", tio.Ispeed, tio.Ospeed)
			}
		})
	}
}

func TestConfigureMarkSpaceAndArbitraryBaud(t *testing.T) {
	tio := &unix.Termios{}
	err := configure(tio, contracts.SerialSettings{Baud: 9600, DataBits: 8, Parity: "mark", StopBits: 1, Flow: "none"})
	tio2 := &unix.Termios{}
	err2 := configure(tio2, contracts.SerialSettings{Baud: 250000, DataBits: 8, Parity: "none", StopBits: 1, Flow: "none"})
	if runtime.GOOS == "linux" {
		if err != nil || uint64(tio.Cflag)&uint64(cmspar) == 0 || tio.Cflag&unix.PARODD == 0 {
			t.Fatalf("mark: %v %x", err, tio.Cflag)
		}
		tio3 := &unix.Termios{}
		if err := configure(tio3, contracts.SerialSettings{Baud: 9600, DataBits: 8, Parity: "space", StopBits: 1, Flow: "none"}); err != nil || tio3.Cflag&unix.PARODD != 0 {
			t.Fatalf("space: %v", err)
		}
		if err2 != nil || tio2.Ospeed != 250000 {
			t.Fatalf("arbitrary baud: %v", err2)
		}
	} else {
		if !errors.Is(err, ErrUnsupported) || !errors.Is(err2, ErrUnsupported) {
			t.Fatalf("expected unsupported: %v %v", err, err2)
		}
	}
}

func openPair(t *testing.T) (*os.File, Port) {
	t.Helper()
	m, s, err := pty.Open()
	if err != nil {
		t.Skip("no pty:", err)
	}
	name := s.Name()
	t.Cleanup(func() { m.Close(); s.Close() })
	p, err := Open(name, contracts.SerialSettings{Baud: 115200, DataBits: 8, Parity: "none", StopBits: 1, Flow: "none"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return m, p
}

func TestPtyReadWrite(t *testing.T) {
	m, p := openPair(t)
	if p.Name() == "" {
		t.Fatal("name")
	}
	if _, err := m.Write([]byte("ping\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, err := p.Read(buf)
	if err != nil || string(buf[:n]) != "ping\n" {
		t.Fatalf("read %q %v (raw mode should pass bytes unchanged)", buf[:n], err)
	}
	if _, err := p.Write([]byte("pong\r")); err != nil {
		t.Fatal(err)
	}
	n, err = m.Read(buf)
	if err != nil || string(buf[:n]) != "pong\r" {
		t.Fatalf("master read %q %v", buf[:n], err)
	}
	if err := p.Apply(contracts.SerialSettings{Baud: 9600, DataBits: 7, Parity: "even", StopBits: 2, Flow: "rtscts"}); err != nil {
		t.Fatal(err)
	}
	if err := p.Apply(contracts.SerialSettings{Baud: 9600, DataBits: 8, Parity: "none", StopBits: 1, Flow: "dtrdsr"}); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	// Modem lines and BREAK are not supported on ptys on every OS; they must
	// either work or return an error, never hang.
	_, _ = p.Lines()
	_ = p.SetLines(true, true)
	_ = p.Break(time.Millisecond)
}

func TestCloseUnblocksRead(t *testing.T) {
	_, p := openPair(t)
	done := make(chan error, 1)
	go func() {
		_, err := p.Read(make([]byte, 8))
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	p.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error after close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read not unblocked by Close")
	}
}

func TestOpenErrors(t *testing.T) {
	ok := contracts.DefaultSerialSettings()
	if _, err := Open(filepath.Join(t.TempDir(), "missing"), ok); err == nil {
		t.Fatal("missing file opened")
	}
	f := filepath.Join(t.TempDir(), "regular")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(f, ok); err == nil {
		t.Fatal("regular file accepted as tty")
	}
	bad := ok
	bad.DataBits = 3
	if _, err := Open(f, bad); err == nil {
		t.Fatal("invalid settings accepted")
	}
}
