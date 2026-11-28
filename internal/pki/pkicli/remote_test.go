package pkicli

import (
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/pki"
)

// agentServer runs the agent's PKI admin endpoints over mTLS for state dir dir.
func agentServer(t *testing.T, dir string) string {
	t.Helper()
	ca, err := pki.LoadCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ca.IssueToDisk(pki.IdentityAgent, pki.IssueOptions{}); err != nil {
		t.Fatal(err)
	}
	rot, err := pki.NewRotator(pki.RotatorOptions{StateDir: dir, Component: pki.IdentityAgent, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	pki.RegisterAdmin(mux, ca)
	srv := httptest.NewUnstartedServer(pki.Authorize(pki.AgentMatrix(), mux))
	srv.Listener = tls.NewListener(srv.Listener, rot.ServerTLSConfig())
	srv.Config.ErrorLog = nil
	srv.Start()
	t.Cleanup(srv.Close)
	return strings.Replace(srv.URL, "http://", "https://", 1)
}

func TestRemoteCommands(t *testing.T) {
	dir := t.TempDir()
	if code, _, errs := run("init", "--state-dir", dir); code != 0 {
		t.Fatal(errs)
	}
	url := agentServer(t, dir)
	// No csdctl certificate yet.
	if code, _, errs := run("list", "--state-dir", dir, "--agent", url); code != 1 || !strings.Contains(errs, "csdctl client certificate") {
		t.Fatalf("%d %q", code, errs)
	}
	if code, _, errs := run("issue", "csdctl", "--state-dir", dir); code != 0 {
		t.Fatal(errs)
	}
	// Issue on the device.
	code, out, errs := run("issue", "broker", "--state-dir", dir, "--agent", url, "--dns", "b.invalid", "--ip", "192.0.2.9")
	if code != 0 || !strings.Contains(out, "on the device in "+pki.ComponentDir(dir, "broker")) {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	// Issue with a local key.
	outDir := filepath.Join(t.TempDir(), "remote")
	code, out, errs = run("issue", "csdctl", "--state-dir", dir, "--agent", url, "--out", outDir)
	if code != 0 || !strings.Contains(out, outDir) {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	for name, mode := range map[string]os.FileMode{pki.KeyFile: 0o600, pki.CertFile: 0o644, pki.CAFile: 0o644} {
		fi, err := os.Stat(filepath.Join(outDir, name))
		if err != nil || fi.Mode().Perm() != mode {
			t.Fatalf("%s: %v %v", name, fi, err)
		}
	}
	if _, err := tls.LoadX509KeyPair(filepath.Join(outDir, pki.CertFile), filepath.Join(outDir, pki.KeyFile)); err != nil {
		t.Fatal(err)
	}
	// List and revoke.
	code, out, _ = run("list", "--state-dir", dir, "--agent", url)
	if code != 0 || !strings.Contains(out, "broker") {
		t.Fatalf("%d %q", code, out)
	}
	code, out, errs = run("revoke", "broker", "--state-dir", dir, "--agent", url)
	if code != 0 || !strings.Contains(out, "revoked 1") {
		t.Fatalf("%d %q %q", code, out, errs)
	}
	// Agent errors are reported.
	if code, _, errs := run("revoke", "0123456789abcdef0123456789abcdef", "--state-dir", dir, "--agent", url); code != 1 || !strings.Contains(errs, "not found") {
		t.Fatalf("%d %q", code, errs)
	}
	if code, _, errs := run("issue", "Bad", "--state-dir", dir, "--agent", url); code != 1 || !strings.Contains(errs, "invalid") {
		t.Fatalf("%d %q", code, errs)
	}
	// Usage errors.
	if code, _, _ := run("issue", "x", "--state-dir", dir, "--agent", "http://insecure"); code != 2 {
		t.Fatal("http accepted")
	}
	if code, _, _ := run("issue", "x", "--state-dir", dir, "--out", outDir); code != 2 {
		t.Fatal("--out without --agent")
	}
	if code, _, _ := run("revoke", "x", "--state-dir", dir, "--agent", "https://127.0.0.1:1"); code != 1 {
		t.Fatal("unreachable agent")
	}
	if code, _, _ := run("list", "--state-dir", dir, "--agent", "https://127.0.0.1:1"); code != 1 {
		t.Fatal("unreachable agent")
	}
}
