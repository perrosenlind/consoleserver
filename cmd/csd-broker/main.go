// Command csd-broker is the session broker (docs/01-architecture.md §2,
// ADR-001..004): it owns logical sessions, TX arbitration, configuration
// locks, logging and Serial-over-IP, and talks to csd-agent over mTLS. All
// wiring lives in internal/broker/brokerd.
package main

import (
	"context"
	"os"

	"github.com/perrosenlind/consoleserver/internal/broker/brokerd"
	"github.com/perrosenlind/consoleserver/internal/obs"
)

func main() {
	ctx, stop := obs.ShutdownContext(context.Background())
	code := brokerd.Main(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
