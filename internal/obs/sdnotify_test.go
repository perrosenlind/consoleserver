package obs

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestNotify(t *testing.T) {
	old := notifySocket
	t.Cleanup(func() { notifySocket = old })

	notifySocket = func() string { return "" }
	if err := Notify(NotifyReady); err != nil {
		t.Fatal(err)
	}

	dir, err := os.MkdirTemp("", "sdn")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "n.sock")
	l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Skip("unixgram unsupported:", err)
	}
	defer l.Close()
	notifySocket = func() string { return path }
	if err := Notify(NotifyReady); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	_ = l.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := l.Read(buf)
	if err != nil || string(buf[:n]) != NotifyReady {
		t.Fatal(string(buf[:n]), err)
	}

	notifySocket = func() string { return filepath.Join(dir, "missing.sock") }
	if err := Notify(NotifyStopping); err == nil {
		t.Fatal("expected error for missing socket")
	}
	notifySocket = func() string { return "@csd-test-abstract-nonexistent" }
	_ = Notify(NotifyStopping) // abstract path: platform dependent, must not panic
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
	t.Setenv("WATCHDOG_PID", strconv.Itoa(os.Getpid()+1))
	if WatchdogInterval() != 0 {
		t.Fatal("other pid")
	}
	t.Setenv("WATCHDOG_USEC", "")
	WatchdogLoop(context.Background(), nil) // returns immediately
}

func TestWatchdogLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var pings, checks atomic.Int32
	done := make(chan struct{})
	go func() {
		watchdogLoop(ctx, 5*time.Millisecond, func() error {
			if checks.Add(1)%2 == 0 {
				return errors.New("not live")
			}
			return nil
		}, func(s string) error {
			if s != NotifyWatchdog {
				t.Error(s)
			}
			pings.Add(1)
			return errors.New("ignored")
		})
		close(done)
	}()
	deadline := time.Now().Add(2 * time.Second)
	for pings.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if pings.Load() < 2 || checks.Load() <= pings.Load() {
		t.Fatal(pings.Load(), checks.Load())
	}
	watchdogLoop(ctx, 0, nil, nil)
	// nil check pings unconditionally
	ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel2()
	var n atomic.Int32
	watchdogLoop(ctx2, 5*time.Millisecond, nil, func(string) error { n.Add(1); return nil })
	if n.Load() == 0 {
		t.Fatal("no ping")
	}
}
