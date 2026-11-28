package system

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const aptListOut = `Listing... Done
openssl/stable-security 3.0.15-1~deb12u1 arm64 [upgradable from: 3.0.14-1~deb12u2]
libssl3/stable-security,stable 3.0.15-1~deb12u1 arm64 [upgradable from: 3.0.14-1~deb12u2]
tzdata/stable-updates 2026a-0+deb12u1 all [upgradable from: 2025b-0+deb12u1]
weird line without slash
BAD_NAME/stable 1 arm64
short/x
`

func TestParseAptUpgradable(t *testing.T) {
	items, trunc := ParseAptUpgradable([]byte(aptListOut))
	if trunc || len(items) != 3 {
		t.Fatalf("%+v", items)
	}
	if p := items[0]; p.Name != "openssl" || p.Suite != "stable-security" || p.Candidate != "3.0.15-1~deb12u1" || p.Arch != "arm64" || p.Current != "3.0.14-1~deb12u2" || !p.Security {
		t.Fatalf("%+v", p)
	}
	if !items[1].Security || items[2].Security || items[2].Arch != "all" {
		t.Fatalf("%+v", items)
	}
	var big strings.Builder
	for i := 0; i < MaxUpgradable+5; i++ {
		big.WriteString("pkg/stable 1 all\n")
	}
	if items, trunc := ParseAptUpgradable([]byte(big.String())); !trunc || len(items) != MaxUpgradable {
		t.Fatal(len(items), trunc)
	}
	if items, _ := ParseAptUpgradable(nil); items == nil {
		t.Fatal("nil slice")
	}
}

func TestUpgradable(t *testing.T) {
	e, ch := newEnv(t)
	ch.on("systemd-run --pipe --wait --collect --quiet --no-ask-password --unit=csd-apt-list", systest.Output(aptListOut))
	rec := e.do("GET", "/agent/v1/system/packages/upgradable", nil)
	l := decode[UpgradableList](t, rec)
	if rec.Code != 200 || len(l.Items) != 3 || l.Refreshed {
		t.Fatalf("%d %+v", rec.Code, l)
	}
	if e.hasLine("systemd-run --pipe --wait --collect --quiet --no-ask-password --unit=csd-apt-update.service --setenv=DEBIAN_FRONTEND=noninteractive --setenv=APT_LISTCHANGES_FRONTEND=none --setenv=NEEDRESTART_SUSPEND=1 --setenv=LC_ALL=C.UTF-8 -- apt-get -q update") {
		t.Fatal("refreshed without flag")
	}
	rec = e.do("GET", "/agent/v1/system/packages/upgradable?refresh=1", nil)
	if l := decode[UpgradableList](t, rec); !l.Refreshed {
		t.Fatal("not refreshed")
	}
	e.requireLine("systemd-run --pipe --wait --collect --quiet --no-ask-password --unit=csd-apt-update.service --setenv=DEBIAN_FRONTEND=noninteractive --setenv=APT_LISTCHANGES_FRONTEND=none --setenv=NEEDRESTART_SUSPEND=1 --setenv=LC_ALL=C.UTF-8 -- apt-get -q update")
	found := false
	for _, line := range e.lines() {
		if strings.HasPrefix(line, "systemd-run --pipe --wait --collect --quiet --no-ask-password --unit=csd-apt-list-") && strings.HasSuffix(line, ".service --setenv=LC_ALL=C.UTF-8 -- apt list --upgradable") {
			found = true
		}
	}
	if !found {
		t.Fatal(e.lines())
	}

	// apt-get update failures
	ch.on("systemd-run --pipe --wait --collect --quiet --no-ask-password --unit=csd-apt-update.service", systest.Fail(100, "E: Could not get lock /var/lib/apt/lists/lock"))
	_, err := e.svc.Upgradable(context.Background(), true)
	wantCode(t, err, contracts.ErrConflict)
	ch.on("systemd-run --pipe --wait --collect --quiet --no-ask-password --unit=csd-apt-update.service", systest.Fail(100, "network"))
	_, err = e.svc.Upgradable(context.Background(), true)
	wantCode(t, err, contracts.ErrUnavailable)
	e.locked["/var/lib/apt/lists/lock"] = true
	_, err = e.svc.Upgradable(context.Background(), true)
	wantCode(t, err, contracts.ErrConflict)
	ch.on("systemd-run --pipe --wait --collect --quiet --no-ask-password --unit=csd-apt-list", systest.Fail(1, "x"))
	_, err = e.svc.Upgradable(context.Background(), false)
	wantCode(t, err, contracts.ErrUnavailable)
}

func TestUpgradableRefreshForbidden(t *testing.T) {
	e, _ := newEnv(t)
	mux := http.NewServeMux()
	e.svc.Register(mux, IdentityAuthorizer(func(*http.Request) string { return "recovery" }))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/agent/v1/system/packages/upgradable?refresh=true", nil))
	if rec.Code != 403 {
		t.Fatal(rec.Code)
	}
}

func TestUpgradeValidation(t *testing.T) {
	e, _ := newEnv(t)
	ctx := context.Background()
	_, err := e.svc.Upgrade(ctx, UpgradeRequest{})
	wantCode(t, err, contracts.ErrInvalid)
	_, err = e.svc.Upgrade(ctx, UpgradeRequest{Confirm: true, Packages: []string{"ok", "Bad;rm"}})
	wantCode(t, err, contracts.ErrInvalid)
	many := make([]string, MaxUpgradePackages+1)
	for i := range many {
		many[i] = "p"
	}
	_, err = e.svc.Upgrade(ctx, UpgradeRequest{Confirm: true, Packages: many})
	wantCode(t, err, contracts.ErrInvalid)
	e.locked["/var/lib/dpkg/lock-frontend"] = true
	_, err = e.svc.Upgrade(ctx, UpgradeRequest{Confirm: true})
	wantCode(t, err, contracts.ErrConflict)
	delete(e.locked, "/var/lib/dpkg/lock-frontend")
	e.fs.Set("/var/lib/csd/watchdog/maintenance", "4242 boot-1\n")
	e.fs.Set("/proc/4242/status", "")
	_, err = e.svc.Upgrade(ctx, UpgradeRequest{Confirm: true})
	wantCode(t, err, contracts.ErrConflict)
	// probe errors are logged and ignored
	e.svc.deps.LockHeld = func(string) (bool, error) { return false, errors.New("eperm") }
	if err := e.svc.checkDpkgLocks(); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeJob(t *testing.T) {
	e, ch := newEnv(t)
	ch.on("systemctl show --no-pager -p LoadState", unitShow(showRunning, showOK))
	e.fs.Set("/run/reboot-required", "*** System restart required ***\n")
	e.fs.Set("/run/reboot-required.pkgs", "linux-image-arm64\nlibc6\n")
	rec := e.do("POST", "/agent/v1/system/packages/upgrade", UpgradeRequest{Confirm: true, Packages: []string{"openssl", "libssl3"}})
	if rec.Code != 202 {
		t.Fatal(rec.Code, rec.Body)
	}
	e.requireLine("systemd-run --unit=csd-os-update.service --description=csd OS package upgrade --property=RemainAfterExit=yes --no-ask-password --quiet " +
		"--setenv=DEBIAN_FRONTEND=noninteractive --setenv=APT_LISTCHANGES_FRONTEND=none --setenv=NEEDRESTART_SUSPEND=1 --setenv=LC_ALL=C.UTF-8 -- " +
		"apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold --only-upgrade install openssl libssl3")
	id := decode[struct {
		OperationID string `json:"operation_id"`
	}](t, rec).OperationID
	// a second upgrade conflicts while the first runs; refresh too
	if b := e.svc.jobs.busy(); b != nil {
		_, err := e.svc.Upgrade(context.Background(), UpgradeRequest{Confirm: true})
		wantCode(t, err, contracts.ErrConflict)
		_, err = e.svc.Upgradable(context.Background(), true)
		wantCode(t, err, contracts.ErrConflict)
	}
	got := e.waitJob(id)
	if got.State != JobSucceeded || got.Params["packages"] != "openssl libssl3" ||
		!strings.Contains(string(got.Result), `"reboot_required":true,"reboot_packages":["linux-image-arm64","libc6"]`) {
		t.Fatalf("%+v %s", got, got.Result)
	}
	// all packages, failure with lock message
	ch.on("systemctl show --no-pager -p LoadState", unitShow(showFailed))
	ch.on("journalctl", systest.Output("E: Could not get lock /var/lib/dpkg/lock-frontend\n"))
	e.fs.Remove("/run/reboot-required")
	j, err := e.svc.Upgrade(context.Background(), UpgradeRequest{Confirm: true})
	if err != nil {
		t.Fatal(err)
	}
	e.requireLine("systemd-run --unit=csd-os-update.service --description=csd OS package upgrade --property=RemainAfterExit=yes --no-ask-password --quiet " +
		"--setenv=DEBIAN_FRONTEND=noninteractive --setenv=APT_LISTCHANGES_FRONTEND=none --setenv=NEEDRESTART_SUSPEND=1 --setenv=LC_ALL=C.UTF-8 -- " +
		"apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade")
	got = e.waitJob(j.ID)
	if got.State != JobFailed || got.Error.Code != contracts.ErrConflict || got.Params["packages"] != "all" {
		t.Fatalf("%+v", got.Error)
	}
	if rec := e.do("POST", "/agent/v1/system/packages/upgrade", "{"); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func TestHostCmd(t *testing.T) {
	c := hostCmd("u.service", nil, "umount", "-l", "/x")
	if got := strings.Join(c.Argv(), " "); got != "systemd-run --pipe --wait --collect --quiet --no-ask-password --unit=u.service -- umount -l /x" {
		t.Fatal(got)
	}
	_ = sys.Cmd{}
}
