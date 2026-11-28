package agentd

import (
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/system"
	"github.com/perrosenlind/consoleserver/internal/pki"
)

// TestEveryGrantedActionIsReachable: an action in SystemActions that no
// route reachable through the path matrix uses is a dead (and misleading)
// grant, as storage.read for csdctl was.
func TestEveryGrantedActionIsReachable(t *testing.T) {
	prefixFor := map[string]string{
		system.ActionSystemRead: "/agent/v1/system/versions", system.ActionSystemWrite: "/agent/v1/system/timezone",
		system.ActionUpdate: "/agent/v1/system/update/stage", system.ActionRollback: "/agent/v1/system/update/rollback",
		system.ActionPackages: "/agent/v1/system/packages/upgrade", system.ActionPower: "/agent/v1/system/reboot",
		system.ActionStorageRead: "/agent/v1/storage/mounts", system.ActionStorageWrite: "/agent/v1/storage/mounts/x",
	}
	m := Matrix()
	for id, acts := range SystemActions() {
		for _, a := range acts {
			p, ok := prefixFor[a]
			if !ok {
				t.Fatalf("no route known for %s", a)
			}
			if !m.Allowed(p, id) {
				t.Errorf("%s is granted %s but the path matrix denies %s", id, a, p)
			}
		}
	}
}

// TestStartReissuesStaleCertificates: an agent started after a long
// power-off re-issues expired component certificates (ADR-017) and serves
// the PKI admin endpoints to csdctl only.
func TestStartReissuesStaleCertificates(t *testing.T) {
	cfg, state := env(t, "")
	ca := initPKI(t, state, "agent", "app", "csdctl")
	old := time.Now().Add(-40 * 24 * time.Hour)
	if _, err := ca.IssueToDisk("broker", pki.IssueOptions{NotBefore: old}); err != nil {
		t.Fatal(err)
	}
	if _, err := ca.IssueToDisk("agent", pki.IssueOptions{NotBefore: old}); err != nil {
		t.Fatal(err)
	}
	s, err := Parse([]string{"--config", cfg, "--listen", "127.0.0.1:0", "--no-network-services", "--sysfs-root", t.TempDir()}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	r := start(t, s, Hooks{SystemDeps: fakeSystem()})
	for _, c := range []string{"broker", "agent"} {
		b, _ := os.ReadFile(filepath.Join(pki.ComponentDir(state, c), pki.CertFile))
		cert, err := pki.ParseCertPEM(b)
		if err != nil || time.Now().After(cert.NotAfter) {
			t.Fatalf("%s not re-issued: %v", c, err)
		}
	}
	base := "https://" + r.addr
	ctl, app, broker := client(t, state, "csdctl"), client(t, state, "app"), client(t, state, "broker")
	if got := status(t, ctl, "GET", base+pki.CertsPath, ""); got != 200 {
		t.Fatal("csdctl certs", got)
	}
	if got := status(t, app, "POST", base+pki.IssuePath, `{"component":"app"}`); got != http.StatusForbidden {
		t.Fatal("app issue", got)
	}
	if got := status(t, broker, "GET", base+pki.CRLURLPath, ""); got != 200 {
		t.Fatal("broker crl", got)
	}
	if got := status(t, ctl, "POST", base+pki.RevokePath, `{"target":"broker"}`); got != 200 {
		t.Fatal("csdctl revoke", got)
	}
}

func TestReissueLogsErrors(t *testing.T) {
	_, state := env(t, "")
	ca := initPKI(t, state)
	dir := pki.ComponentDir(state, "broker")
	_ = os.MkdirAll(dir, 0o500)
	defer os.Chmod(dir, 0o750)
	var buf syncBuf
	reissue(ca, slog.New(slog.NewTextHandler(&buf, nil)))
	if !strings.Contains(buf.String(), "re-issuing component certificates failed") {
		t.Fatal(buf.String())
	}
}
