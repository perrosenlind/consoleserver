// Package obs provides observability primitives shared by all csd binaries:
// build version, structured logging, health reporting, graceful shutdown and
// bounded-resource helpers.
package obs

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

// Version is the build version, set at link time:
//
//	-ldflags "-X github.com/perrosenlind/consoleserver/internal/obs.Version=v1.2.3"
var Version = "dev"

// startTime is the process start time used for uptime reporting.
var startTime = time.Now()

// Uptime returns the time since process start.
func Uptime() time.Duration { return time.Since(startTime) }

// ParseLevel converts a level string (debug, info, warn/warning, error) to a
// slog.Level. The empty string means info.
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	}
	return slog.LevelInfo, fmt.Errorf("obs: unknown log level %q", s)
}

// NewLogger returns a JSON slog logger writing to w at the given level.
// Every record carries the component name and build version.
func NewLogger(w io.Writer, component, level string) (*slog.Logger, error) {
	lvl, err := ParseLevel(level)
	if err != nil {
		return nil, err
	}
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: lvl})
	return slog.New(h).With(slog.String("component", component), slog.String("version", Version)), nil
}

// SetupLogger builds a JSON logger on stderr and installs it as the slog
// default. An invalid level falls back to info and is reported in the log.
func SetupLogger(component, level string) *slog.Logger {
	l, err := NewLogger(os.Stderr, component, level)
	if err != nil {
		l, _ = NewLogger(os.Stderr, component, "info")
		l.Warn("invalid log level, using info", slog.String("level", level))
	}
	slog.SetDefault(l)
	return l
}

// ShutdownContext returns a context cancelled on SIGINT or SIGTERM. Call stop
// to release the signal handler; a further signal then terminates the
// process with default behaviour.
func ShutdownContext(parent context.Context) (ctx context.Context, stop context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}

// Shutdown runs fn with a fresh context bounded by timeout. It is meant for
// cleanup after the main context was cancelled (e.g. http.Server.Shutdown).
func Shutdown(timeout time.Duration, fn func(ctx context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return fn(ctx)
}
