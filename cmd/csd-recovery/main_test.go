package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/recovery"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestVersionAndFlags(t *testing.T) {
	var out, errb bytes.Buffer
	if c := run(context.Background(), []string{"--version"}, env(nil), &out, &errb, nil); c != 0 || !strings.HasPrefix(out.String(), "csd-recovery ") {
		t.Fatalf("%d %q", c, out.String())
	}
	if c := run(context.Background(), []string{"--bogus"}, env(nil), &out, &errb, nil); c != 2 {
		t.Fatal("bad flag")
	}
	if c := run(context.Background(), []string{"--log-level", "loud"}, env(nil), &out, &errb, nil); c != 2 {
		t.Fatal("bad log level")
	}
}

func TestHealthcheck(t *testing.T) {
	var out, errb bytes.Buffer
	if c := run(context.Background(), []string{"--healthcheck"}, env(map[string]string{"CSD_RECOVERY_LISTEN": "127.0.0.1:1"}), &out, &errb, nil); c != 1 {
		t.Fatalf("healthcheck against nothing = %d", c)
	}
}

func TestServeWiring(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "csd.yaml")
	os.WriteFile(cfg, []byte("app:\n  listeners:\n    - {address: \"192.0.2.10:443\"}\n"), 0o640)
	var got []recovery.Listener
	serve := func(_ *recovery.Server, ls []recovery.Listener) error { got = ls; return nil }
	var out, errb bytes.Buffer
	e := env(map[string]string{"CSD_RECOVERY_MODE": "1", "CSD_CONFIG": cfg})
	if c := run(context.Background(), nil, e, &out, &errb, serve); c != 0 {
		t.Fatalf("run = %d %s", c, errb.String())
	}
	if len(got) != 2 || got[1].Addr != "192.0.2.10:8080" || !got[1].TLS {
		t.Fatalf("listeners = %+v", got)
	}
	// Missing config in recovery mode: still serves loopback.
	if c := run(context.Background(), []string{"--config", filepath.Join(dir, "none")}, env(map[string]string{"CSD_RECOVERY_MODE": "1"}), &out, &errb, serve); c != 0 {
		t.Fatal("missing config")
	}
	if len(got) != 1 || got[0].Addr != "127.0.0.1:8080" {
		t.Fatalf("listeners = %+v", got)
	}
	failing := func(*recovery.Server, []recovery.Listener) error { return errors.New("bind") }
	if c := run(context.Background(), nil, env(nil), &out, &errb, failing); c != 1 {
		t.Fatal("serve error")
	}
}

func TestServeReal(t *testing.T) {
	// Plain loopback: pick a free port, serve until cancelled, health-check it.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	var out, errb bytes.Buffer
	go func() {
		done <- run(ctx, nil, env(map[string]string{"CSD_RECOVERY_LISTEN": addr}), &out, &errb, nil)
	}()
	ok := false
	for range 400 {
		var o, e bytes.Buffer
		if run(context.Background(), []string{"--healthcheck"}, env(map[string]string{"CSD_RECOVERY_LISTEN": addr}), &o, &e, nil) == 0 {
			ok = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if c := <-done; c != 0 || !ok {
		t.Fatalf("run = %d healthy=%v %s", c, ok, errb.String())
	}
	// TLS path: serveReal generates a certificate in the state dir; use an unwritable state dir
	// so nothing is persisted, and a cancelled context so Serve returns at once.
	s, err := recovery.New(recovery.Options{Root: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if err := serveReal(cctx, nilLogger(), s, []recovery.Listener{{Addr: "127.0.0.1:0", TLS: true}}); err != nil {
		t.Fatal(err)
	}
}

func nilLogger() *slog.Logger { return slog.New(slog.DiscardHandler) }
