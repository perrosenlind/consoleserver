// Command csd-agent is the privileged Host Agent (docs/01-architecture.md,
// ADR-001): it owns every serial/pty FD, USB discovery/hotplug, host health,
// network services and the internal CA, and serves the internal /agent/v1
// API over mTLS. All wiring lives in internal/agent/agentd.
package main

import (
	"context"
	"os"

	"github.com/perrosenlind/consoleserver/internal/agent/agentd"
	"github.com/perrosenlind/consoleserver/internal/obs"
)

func main() {
	ctx, stop := obs.ShutdownContext(context.Background())
	code := agentd.Main(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
