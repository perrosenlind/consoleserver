package agentd

import (
	"io"
	"slices"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/agent/system"
	"github.com/perrosenlind/consoleserver/internal/pki"
)

func fakeSystem() system.Deps {
	return system.Deps{Runner: systest.NewRunner(), FS: systest.NewFS(), Clock: systest.NewClock(),
		LockHeld: func(string) (bool, error) { return false, nil }}
}

func TestSystemActionsAndMatrix(t *testing.T) {
	a := SystemActions()
	if !slices.Contains(a[pki.IdentityCSDCtl], system.ActionUpdate) || slices.Contains(a[pki.IdentityCSDCtl], system.ActionPower) {
		t.Fatal(a[pki.IdentityCSDCtl])
	}
	if len(a["app"]) != len(system.AllActions) || !slices.Contains(a["recovery"], system.ActionRollback) {
		t.Fatal(a)
	}
	if slices.Contains(system.IdentityActions[pki.IdentityCSDCtl], system.ActionUpdate) {
		t.Fatal("package table must not be modified")
	}
	m := Matrix()
	if !m.Allowed("/agent/v1/storage/mounts", pki.IdentityApp) || m.Allowed("/agent/v1/storage/mounts", pki.IdentityBroker) {
		t.Fatal("storage")
	}
	if !m.Allowed("/agent/v1/system/versions", pki.IdentityRecovery) || !m.Allowed("/agent/v1/system/versions", pki.IdentityCSDCtl) {
		t.Fatal("system")
	}
}

func TestRunMTLSSystem(t *testing.T) {
	cfg, state := env(t, "")
	initPKI(t, state, "agent", "app", "broker", "csdctl", "recovery")
	s, err := Parse([]string{"--config", cfg, "--listen", "127.0.0.1:0", "--no-network-services", "--sysfs-root", t.TempDir()}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	r := start(t, s, Hooks{SystemDeps: fakeSystem()})
	base := "https://" + r.addr
	app, broker, ctl, rec := client(t, state, "app"), client(t, state, "broker"), client(t, state, "csdctl"), client(t, state, "recovery")
	if got := status(t, app, "GET", base+"/agent/v1/storage/mounts", ""); got != 200 {
		t.Fatal("app storage", got)
	}
	if got := status(t, broker, "GET", base+"/agent/v1/storage/mounts", ""); got != 403 {
		t.Fatal("broker storage", got)
	}
	if got := status(t, ctl, "GET", base+"/agent/v1/system/jobs", ""); got != 200 {
		t.Fatal("csdctl jobs", got)
	}
	if got := status(t, ctl, "POST", base+"/agent/v1/system/reboot", "{}"); got != 403 {
		t.Fatal("csdctl power", got)
	}
	if got := status(t, rec, "GET", base+"/agent/v1/system/jobs", ""); got != 200 {
		t.Fatal("recovery read", got)
	}
	if got := status(t, rec, "PUT", base+"/agent/v1/system/timezone", `{"timezone":"UTC"}`); got != 403 {
		t.Fatal("recovery write", got)
	}
}
