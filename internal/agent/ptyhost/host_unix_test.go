//go:build linux || darwin

package ptyhost

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/portmgr"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newHost(t *testing.T, cfg Config) (*Host, *portmgr.Manager) {
	m := portmgr.New(portmgr.Options{Logger: quiet()})
	t.Cleanup(m.CloseAll)
	cfg.RunAsCurrentUser = true
	cfg.AllowRoot = cfg.AllowRoot || os.Getuid() == 0 // CI containers run as root
	cfg.Shell = "/bin/sh"
	return New(cfg, m, quiet()), m
}

func readUntil(t *testing.T, s *portmgr.Subscription, want string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var b strings.Builder
	for !strings.Contains(b.String(), want) {
		fs, err := s.Next(ctx)
		if err != nil {
			t.Fatalf("waiting for %q: %v; got %q", want, err, b.String())
		}
		for _, f := range fs {
			if f.Type == contracts.AgentFrameRX {
				b.Write(f.Payload)
			}
		}
	}
	return b.String()
}

func TestShellSession(t *testing.T) {
	h, m := newHost(t, Config{})
	pi, err := h.Open(contracts.PTYOpenRequest{Cols: 100, Rows: 30, Env: []string{"CSD_TEST=abc"}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(pi.Key, "pty:") || !pi.Open || h.Count() != 1 {
		t.Fatalf("%+v", pi)
	}
	p, err := m.Get(pi.Key)
	if err != nil {
		t.Fatal(err)
	}
	s := p.Ring().Subscribe(0, false)
	defer s.Close()
	if err := p.Send(context.Background(), []byte("echo marker-$CSD_TEST-$((40+2))\n")); err != nil {
		t.Fatal(err)
	}
	readUntil(t, s, "marker-abc-42")
	if err := p.Resize(120, 40); err != nil {
		t.Fatal(err)
	}
	if err := p.Send(context.Background(), []byte("stty size\n")); err != nil {
		t.Fatal(err)
	}
	readUntil(t, s, "40 120")
	if err := p.Resize(0, 1); err == nil {
		t.Fatal("bad size accepted")
	}
	if err := p.Break(time.Millisecond); err == nil {
		t.Fatal("break on pty")
	}
	if err := p.SetLines(true, true); err == nil {
		t.Fatal("lines on pty")
	}
	if err := p.ApplySettings(contracts.DefaultSerialSettings()); err != nil {
		t.Fatal(err)
	}
	// exit -> PortGone, then the port is removed
	if err := p.Send(context.Background(), []byte("exit\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("port not removed after exit")
	}
	deadline := time.Now().Add(2 * time.Second)
	for h.Count() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if h.Count() != 0 {
		t.Fatal("session not released")
	}
}

func TestCloseSession(t *testing.T) {
	h, m := newHost(t, Config{MaxSessions: 1})
	pi, err := h.Open(contracts.PTYOpenRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.Open(contracts.PTYOpenRequest{}); !errors.Is(err, ErrLimit) {
		t.Fatalf("limit: %v", err)
	}
	if err := h.Close(pi.Key); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Get(pi.Key); err == nil {
		t.Fatal("still registered")
	}
}

func TestOpenRefusals(t *testing.T) {
	m := portmgr.New(portmgr.Options{Logger: quiet()})
	defer m.CloseAll()
	pw := filepath.Join(t.TempDir(), "passwd")
	os.WriteFile(pw, []byte("root:x:0:0:root:/root:/bin/sh\nnolog:x:900:900::/:/usr/sbin/nologin\ncsd-shell:x:901:901::/nonexistent:/bin/sh\n"), 0o644)

	h := New(Config{PasswdFile: pw, AllowedUsers: []string{"root", "nolog"}}, m, quiet())
	if _, err := h.Open(contracts.PTYOpenRequest{User: "root"}); !errors.Is(err, ErrRootRefused) {
		t.Fatalf("root: %v", err)
	}
	if _, err := h.Open(contracts.PTYOpenRequest{User: "mallory"}); !errors.Is(err, ErrUserDenied) {
		t.Fatalf("denied: %v", err)
	}
	if _, err := h.Open(contracts.PTYOpenRequest{User: "nolog", Shell: "/usr/sbin/nologin"}); err == nil {
		t.Fatal("nologin accepted")
	}
	if _, err := h.Open(contracts.PTYOpenRequest{Shell: "sh"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("relative shell: %v", err)
	}
	if _, err := h.Open(contracts.PTYOpenRequest{Shell: "/nonexistent/shell"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing shell: %v", err)
	}
	if _, err := h.Open(contracts.PTYOpenRequest{Cols: -1}); !errors.Is(err, ErrInvalid) {
		t.Fatal("negative cols")
	}
	if _, err := h.Open(contracts.PTYOpenRequest{Env: []string{"bad"}}); !errors.Is(err, ErrInvalid) {
		t.Fatal("bad env")
	}
	// current user is root and root not allowed
	if os.Getuid() == 0 {
		hr := New(Config{RunAsCurrentUser: true}, m, quiet())
		if _, err := hr.Open(contracts.PTYOpenRequest{}); !errors.Is(err, ErrRootRefused) {
			t.Fatalf("current root: %v", err)
		}
	}
	if len(supplementaryGroups("no-such-user-csd")) != 0 {
		t.Fatal("groups for missing user")
	}
}
