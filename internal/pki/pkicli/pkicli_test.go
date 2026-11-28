package pkicli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/config"
	"github.com/perrosenlind/consoleserver/internal/pki"
)

func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestLifecycle(t *testing.T) {
	dir := t.TempDir()
	if code, out, errs := run("init", "--state-dir", dir); code != 0 || !strings.Contains(out, "CA created") {
		t.Fatalf("init: %d %q %q", code, out, errs)
	}
	if code, _, errs := run("init", "--state-dir", dir); code != 1 || !strings.Contains(errs, "already") {
		t.Fatalf("second init: %d %q", code, errs)
	}
	// Flags after the positional argument are accepted.
	code, out, errs := run("issue", "broker", "--state-dir", dir, "--lifetime", "48h", "--dns", "broker.invalid", "--ip", "192.0.2.5")
	if code != 0 || !strings.Contains(out, "issued broker") {
		t.Fatalf("issue: %d %q %q", code, out, errs)
	}
	cert, err := pki.ParseCertPEM(mustRead(t, filepath.Join(pki.ComponentDir(dir, "broker"), pki.CertFile)))
	if err != nil || len(cert.DNSNames) != 1 || len(cert.IPAddresses) != 1 || cert.NotAfter.Sub(cert.NotBefore).Hours() != 96 {
		t.Fatalf("cert %+v %v", cert, err)
	}
	if code, _, _ := run("issue", "app", "--state-dir", dir); code != 0 {
		t.Fatal("issue app")
	}
	code, out, _ = run("list", "--state-dir", dir)
	if code != 0 || !strings.Contains(out, "COMPONENT") || strings.Count(out, "valid") != 2 {
		t.Fatalf("list: %q", out)
	}
	if code, out, _ := run("revoke", "broker", "--state-dir", dir); code != 0 || !strings.Contains(out, "revoked 1") {
		t.Fatalf("revoke component: %q", out)
	}
	serial := strings.Fields(strings.Split(out, "\n")[1])[1] // app row (sorted: app, broker)
	if code, out, errs := run("revoke", serial, "--state-dir", dir); code != 0 || !strings.Contains(out, "revoked 1") {
		t.Fatalf("revoke serial %s: %q %q", serial, out, errs)
	}
	_, out, _ = run("list", "--state-dir", dir)
	if strings.Count(out, "revoked") != 2 {
		t.Fatalf("list after revoke: %q", out)
	}
	if code, _, _ := run("revoke", "nobody", "--state-dir", dir); code != 1 {
		t.Fatal("revoke unknown must fail")
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestStateDirFromConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(t.TempDir(), "csd.yaml")
	if err := os.WriteFile(cfg, []byte("state_dir: "+dir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(config.EnvStateDir, "")
	if code, _, errs := run("init", "--config", cfg); code != 0 {
		t.Fatal(errs)
	}
	if _, err := os.Stat(filepath.Join(pki.CADir(dir), "ca.pem")); err != nil {
		t.Fatal(err)
	}
	other := t.TempDir()
	t.Setenv(config.EnvStateDir, other)
	if code, _, errs := run("init", "--config", cfg); code != 0 {
		t.Fatal(errs)
	}
	if _, err := os.Stat(filepath.Join(pki.CADir(other), "ca.pem")); err != nil {
		t.Fatal("CSD_STATE_DIR not honoured")
	}
	if code, _, _ := run("list", "--config", filepath.Join(t.TempDir(), "missing.yaml")); code != 1 {
		t.Fatal("missing config must fail")
	}
}

func TestUsageErrors(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		args []string
		code int
	}{
		{nil, 2},
		{[]string{"help"}, 0},
		{[]string{"bogus"}, 2},
		{[]string{"init", "extra", "--state-dir", dir}, 2},
		{[]string{"init", "--nope"}, 2},
		{[]string{"init", "-h"}, 0},
		{[]string{"issue", "--state-dir", dir}, 2},
		{[]string{"issue", "app", "--ip", "not-an-ip", "--state-dir", dir}, 2},
		{[]string{"issue", "app", "--state-dir", dir}, 1}, // no CA yet
		{[]string{"issue", "Bad Name", "--state-dir", dir}, 1},
		{[]string{"revoke", "--state-dir", dir}, 2},
		{[]string{"revoke", "app", "--state-dir", dir}, 1},
		{[]string{"list", "x", "--state-dir", dir}, 2},
		{[]string{"list", "--state-dir", dir}, 1},
	}
	for _, c := range cases {
		if code, _, errs := run(c.args...); code != c.code {
			t.Errorf("%v: code %d want %d (%s)", c.args, code, c.code, errs)
		}
	}
}

func TestSplitList(t *testing.T) {
	if got := splitList(" a, ,b "); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatal(got)
	}
	if splitList("") != nil {
		t.Fatal("empty")
	}
}
