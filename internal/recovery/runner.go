// Package recovery implements csd-recovery, the minimal recovery / safe-mode web UI (requirements
// §82, ADR-016, docs/13-update-recovery.md §7). It is deliberately independent of csd-app,
// csd-broker and the database: it reads files and runs a small fixed set of system commands
// (systemctl, journalctl, ip, the installer and the escalation script) through an injected Runner,
// so it keeps working when the rest of the stack is broken. It never requires the host agent.
//
// There is no login (§33): exposure is limited by binding (loopback by default, the management
// address only in recovery mode), every state change is a POST with a per-process CSRF token and a
// confirmation step, and Host/Origin headers are checked against the bound addresses (ADR-026).
package recovery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

// Runner executes system commands. Implementations must bound output and duration.
type Runner interface {
	// Run executes name with args and returns combined stdout+stderr (possibly truncated).
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	// LookPath reports whether a command is available.
	LookPath(name string) bool
}

// MaxOutput bounds the output kept from one command.
const MaxOutput = 64 << 10

// ExecRunner runs real commands (only used by cmd/csd-recovery).
type ExecRunner struct {
	Timeout time.Duration // per command, default 60s
}

// Run implements Runner.
func (e ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	t := e.Timeout
	if t <= 0 {
		t = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var buf capWriter
	cmd.Stdout, cmd.Stderr = &buf, &buf
	cmd.WaitDelay = 2 * time.Second // do not hang on grandchildren holding the output pipe
	err := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		err = fmt.Errorf("%s: timed out after %s", name, t)
	}
	return buf.Bytes(), err
}

// LookPath implements Runner.
func (ExecRunner) LookPath(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// capWriter keeps the last MaxOutput bytes written to it.
type capWriter struct {
	buf       bytes.Buffer
	truncated bool
}

func (c *capWriter) Write(p []byte) (int, error) {
	n := len(p)
	if len(p) >= MaxOutput {
		c.buf.Reset()
		p = p[len(p)-MaxOutput:]
		c.truncated = true
	} else if c.buf.Len()+len(p) > MaxOutput {
		keep := c.buf.Bytes()[c.buf.Len()+len(p)-MaxOutput:]
		rest := append([]byte(nil), keep...)
		c.buf.Reset()
		c.buf.Write(rest)
		c.truncated = true
	}
	c.buf.Write(p)
	return n, nil
}

// Bytes returns the kept output, prefixed with a marker when truncated.
func (c *capWriter) Bytes() []byte {
	if c.truncated {
		return append([]byte("[... output truncated ...]\n"), c.buf.Bytes()...)
	}
	return c.buf.Bytes()
}
