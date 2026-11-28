package obs

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"strconv"
	"time"
)

// systemd notify states (sd_notify(3)).
const (
	NotifyReady    = "READY=1"
	NotifyStopping = "STOPPING=1"
	NotifyWatchdog = "WATCHDOG=1"
)

// notifySocket is overridable in tests.
var notifySocket = func() string { return os.Getenv("NOTIFY_SOCKET") }

// Notify sends state to the systemd notification socket ($NOTIFY_SOCKET).
// Without a socket (not started by systemd with Type=notify) it is a no-op
// returning nil. Abstract sockets ("@name") are supported.
func Notify(state string) error {
	sock := notifySocket()
	if sock == "" {
		return nil
	}
	if sock[0] == '@' {
		sock = "\x00" + sock[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte(state))
	return err
}

// WatchdogInterval returns half of $WATCHDOG_USEC (the recommended ping
// period) when the watchdog is enabled for this process, else 0.
func WatchdogInterval() time.Duration {
	us, err := strconv.ParseInt(os.Getenv("WATCHDOG_USEC"), 10, 64)
	if err != nil || us <= 0 {
		return 0
	}
	if pid := os.Getenv("WATCHDOG_PID"); pid != "" && pid != strconv.Itoa(os.Getpid()) {
		return 0
	}
	return time.Duration(us) * time.Microsecond / 2
}

// WatchdogLoop sends WATCHDOG=1 every WatchdogInterval() while check
// returns nil, until ctx ends. A failing check skips the ping (so systemd
// restarts a process that is up but not live). Without a watchdog it
// returns immediately.
func WatchdogLoop(ctx context.Context, check func() error) {
	watchdogLoop(ctx, WatchdogInterval(), check, Notify)
}

func watchdogLoop(ctx context.Context, every time.Duration, check func() error, notify func(string) error) {
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if check != nil {
				if err := check(); err != nil {
					slog.Warn("watchdog: liveness check failed, not pinging", "err", err)
					continue
				}
			}
			if err := notify(NotifyWatchdog); err != nil && !errors.Is(err, net.ErrClosed) {
				slog.Debug("watchdog notify", "err", err)
			}
		}
	}
}
