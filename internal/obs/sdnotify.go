package obs

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// systemd notification protocol (sd_notify(3)), implemented in pure Go: a
// single datagram written to the unix socket named by $NOTIFY_SOCKET. Every
// function is a no-op when the variable is unset (not started by systemd
// with Type=notify).

// Notification states.
const (
	SdReady    = "READY=1"
	SdStopping = "STOPPING=1"
	SdWatchdog = "WATCHDOG=1"
	SdReload   = "RELOADING=1"
)

// SdNotify sends state (e.g. "READY=1" or "STATUS=...") to the service
// manager. It reports whether a notification was sent; a nil error with
// false means $NOTIFY_SOCKET is unset.
func SdNotify(state string) (bool, error) {
	addr := os.Getenv("NOTIFY_SOCKET")
	if addr == "" {
		return false, nil
	}
	if strings.HasPrefix(addr, "@") { // abstract namespace (Linux)
		addr = "\x00" + addr[1:]
	} else if !strings.HasPrefix(addr, "/") {
		return false, errors.New("obs: unsupported NOTIFY_SOCKET " + addr)
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: addr, Net: "unixgram"})
	if err != nil {
		return false, err
	}
	defer c.Close()
	_ = c.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte(state)); err != nil {
		return false, err
	}
	return true, nil
}

// WatchdogInterval returns the interval at which WATCHDOG=1 must be sent
// (half of $WATCHDOG_USEC), or 0 when the watchdog is not enabled for this
// process ($WATCHDOG_PID, if set, must equal our pid).
func WatchdogInterval() time.Duration {
	us, err := strconv.ParseInt(os.Getenv("WATCHDOG_USEC"), 10, 64)
	if err != nil || us <= 0 {
		return 0
	}
	if p := os.Getenv("WATCHDOG_PID"); p != "" && p != strconv.Itoa(os.Getpid()) {
		return 0
	}
	return time.Duration(us) * time.Microsecond / 2
}

// RunWatchdog sends WATCHDOG=1 every WatchdogInterval while alive returns
// nil, until ctx is done. A failing liveness check withholds the ping (so
// systemd restarts a wedged process) and is logged. It returns at once when
// no watchdog is configured.
func RunWatchdog(ctx context.Context, log *slog.Logger, alive func(context.Context) error) {
	iv := WatchdogInterval()
	if iv <= 0 {
		return
	}
	if log == nil {
		log = slog.Default()
	}
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if alive != nil {
			cctx, cancel := context.WithTimeout(ctx, iv)
			err := alive(cctx)
			cancel()
			if err != nil {
				log.Error("liveness check failed; withholding watchdog ping", "err", err)
				continue
			}
		}
		if _, err := SdNotify(SdWatchdog); err != nil {
			log.Warn("sd_notify watchdog failed", "err", err)
		}
	}
}

// HealthAlive turns a Health registry into a liveness check: only a
// "failing" report counts as dead.
func HealthAlive(h *Health) func(context.Context) error {
	return func(ctx context.Context) error {
		rep := h.Report(ctx)
		if rep.Status == StatusFailing {
			return errors.New("health failing: " + strings.Join(failingChecks(rep.Checks), ", "))
		}
		return nil
	}
}

func failingChecks(m map[string]string) []string {
	var out []string
	for k, v := range m {
		if strings.HasPrefix(v, StatusFailing) {
			out = append(out, k+"="+v)
		}
	}
	return out
}
