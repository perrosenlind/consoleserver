package obs

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// notifySocket listens on a short unixgram path (macOS limits socket paths
// to 104 bytes, so t.TempDir() is too long) and sets NOTIFY_SOCKET.
func notifySocket(t *testing.T) *net.UnixConn {
	t.Helper()
	dir, err := os.MkdirTemp("", "sd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := filepath.Join(dir, "n")
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: p, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	t.Setenv("NOTIFY_SOCKET", p)
	return c
}

func recv(t *testing.T, c *net.UnixConn, d time.Duration) (string, bool) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 256)
	n, err := c.Read(buf)
	if err != nil {
		return "", false
	}
	return string(buf[:n]), true
}

func TestSdNotifyUnset(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "")
	sent, err := SdNotify(SdReady)
	if sent || err != nil {
		t.Fatal(sent, err)
	}
}

func TestSdNotifySends(t *testing.T) {
	c := notifySocket(t)
	sent, err := SdNotify(SdReady)
	if !sent || err != nil {
		t.Fatal(sent, err)
	}
	if got, ok := recv(t, c, time.Second); !ok || got != SdReady {
		t.Fatalf("got %q", got)
	}
}

func TestSdNotifyErrors(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", "relative/path")
	if _, err := SdNotify(SdReady); err == nil {
		t.Fatal("relative path must fail")
	}
	t.Setenv("NOTIFY_SOCKET", "/nonexistent/csd-notify")
	if _, err := SdNotify(SdReady); err == nil {
		t.Fatal("missing socket must fail")
	}
	t.Setenv("NOTIFY_SOCKET", "@csd-test-abstract-nonexistent")
	_, _ = SdNotify(SdReady) // abstract: error on non-Linux, no listener on Linux; must not panic
}

func TestWatchdogInterval(t *testing.T) {
	t.Setenv("WATCHDOG_USEC", "")
	if WatchdogInterval() != 0 {
		t.Fatal("unset")
	}
	t.Setenv("WATCHDOG_USEC", "30000000")
	t.Setenv("WATCHDOG_PID", "")
	if WatchdogInterval() != 15*time.Second {
		t.Fatal(WatchdogInterval())
	}
	t.Setenv("WATCHDOG_PID", "1")
	if os.Getpid() != 1 && WatchdogInterval() != 0 {
		t.Fatal("foreign pid")
	}
	t.Setenv("WATCHDOG_PID", strconv.Itoa(os.Getpid()))
	if WatchdogInterval() == 0 {
		t.Fatal("own pid")
	}
	t.Setenv("WATCHDOG_USEC", "bad")
	if WatchdogInterval() != 0 {
		t.Fatal("bad")
	}
}

func TestRunWatchdog(t *testing.T) {
	c := notifySocket(t)
	t.Setenv("WATCHDOG_PID", "")
	t.Setenv("WATCHDOG_USEC", "40000") // 20ms interval
	ctx, cancel := context.WithCancel(context.Background())
	healthy := make(chan bool, 1)
	healthy <- false
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunWatchdog(ctx, nil, func(context.Context) error {
			select {
			case ok := <-healthy:
				if !ok {
					return errors.New("wedged")
				}
			default:
			}
			return nil
		})
	}()
	if got, ok := recv(t, c, 2*time.Second); !ok || got != SdWatchdog {
		t.Fatalf("got %q %v", got, ok)
	}
	cancel()
	<-done

	// No watchdog configured: returns immediately.
	t.Setenv("WATCHDOG_USEC", "")
	RunWatchdog(context.Background(), nil, nil)
}

func TestRunWatchdogNilAlive(t *testing.T) {
	c := notifySocket(t)
	t.Setenv("WATCHDOG_PID", "")
	t.Setenv("WATCHDOG_USEC", "20000")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go RunWatchdog(ctx, nil, nil)
	if got, ok := recv(t, c, 2*time.Second); !ok || got != SdWatchdog {
		t.Fatalf("got %q", got)
	}
}

func TestHealthAlive(t *testing.T) {
	h := NewHealth("x", time.Second)
	alive := HealthAlive(h)
	if err := alive(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = h.Register("deg", func(context.Context) error { return Degraded(errors.New("slow")) })
	if err := alive(context.Background()); err != nil {
		t.Fatal("degraded is alive", err)
	}
	_ = h.Register("bad", func(context.Context) error { return errors.New("down") })
	if err := alive(context.Background()); err == nil {
		t.Fatal("failing must be dead")
	}
}

func TestListen(t *testing.T) {
	ln, err := Listen(context.Background(), "127.0.0.1:0", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
	// A malformed address fails without retry.
	if _, err := Listen(context.Background(), "127.0.0.1:notaport", time.Second); err == nil {
		t.Fatal("expected error")
	}
	// RFC 5737 address that is not configured: either FREEBIND succeeds
	// (Linux) or the retry gives up after the budget.
	start := time.Now()
	ln, err = Listen(context.Background(), "192.0.2.1:0", 300*time.Millisecond)
	if err == nil {
		ln.Close()
	} else if time.Since(start) > 5*time.Second {
		t.Fatal("retry did not stop")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ln, err := Listen(ctx, "192.0.2.1:0", time.Minute); err == nil {
		ln.Close()
	}
}
