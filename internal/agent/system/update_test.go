package system

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const bundleSrc = "/var/lib/csd/updates/staging/b1"

// bundleFiles is a minimal valid release bundle.
func bundleFiles(version string) map[string]string {
	f := map[string]string{"scripts/csd-escalate.sh": "#!/bin/sh\n", "installer/install.sh": "#!/bin/sh\n", "ARCH": "linux-arm64\n"}
	if version != "" {
		f["VERSION"] = version + "\n"
	}
	for _, b := range bundleBinaries {
		f["bin/"+b] = "ELF " + b
	}
	for _, u := range bundleUnits {
		f["deploy/systemd/"+u] = "[Unit]\n"
	}
	return f
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func (e *env) writeBundle(files map[string]string) {
	e.t.Helper()
	writeTree(e.t, filepath.Join(e.root, bundleSrc), files, 0o644)
}

func TestValidVersion(t *testing.T) {
	for v, ok := range map[string]bool{"1.5.0": true, "dev-abc+1f": true, "current": false, "previous": false, "recovery": false,
		".hidden": false, "": false, "a/b": false, strings.Repeat("x", 65): false, "1 0": false} {
		if ValidVersion(v) != ok {
			t.Errorf("%q", v)
		}
	}
}

func TestValidRel(t *testing.T) {
	for p, ok := range map[string]bool{"bin/csd-agent": true, "a": true, "/abs": false, "../x": false, "a/../b": false, "": false, "a//b": false, "a/ b": false, "..": false} {
		if validRel(p) != ok {
			t.Errorf("%q", p)
		}
	}
}

func TestStageHappyPath(t *testing.T) {
	e, _ := newEnv(t)
	files := bundleFiles("1.5.0")
	e.writeBundle(files)
	// executable bit preserved for scripts
	_ = os.Chmod(filepath.Join(e.root, bundleSrc, "scripts/csd-escalate.sh"), 0o755)
	// a previous staged version is replaced
	writeTree(t, filepath.Join(e.root, "/var/lib/csd/updates/staged/1.4.0"), map[string]string{"STAGED.json": "{}"}, 0o600)
	want := map[string]string{}
	for p, c := range files {
		want[p] = sum(c)
	}
	j, err := e.svc.Stage(StageRequest{Path: bundleSrc, Version: "1.5.0", Files: want})
	if err != nil {
		t.Fatal(err)
	}
	got := e.waitJob(j.ID)
	if got.State != JobSucceeded {
		t.Fatalf("%+v", got.Error)
	}
	var res StageResult
	_ = json.Unmarshal(got.Result, &res)
	if res.Version != "1.5.0" || res.Path != "/var/lib/csd/updates/staged/1.5.0" || len(res.Files) != len(files) || res.Files["bin/csdctl"] != sum("ELF csdctl") {
		t.Fatalf("%+v", res)
	}
	dst := filepath.Join(e.root, res.Path)
	if fi, _ := os.Stat(filepath.Join(dst, "bin/csd-agent")); fi.Mode().Perm() != 0o755 {
		t.Fatal("binary mode", fi.Mode())
	}
	if fi, _ := os.Stat(filepath.Join(dst, "scripts/csd-escalate.sh")); fi.Mode().Perm() != 0o755 {
		t.Fatal("script mode")
	}
	if fi, _ := os.Stat(filepath.Join(dst, "VERSION")); fi.Mode().Perm() != 0o644 {
		t.Fatal("data mode")
	}
	if _, err := os.Stat(filepath.Join(dst, stagedMeta)); err != nil {
		t.Fatal("meta")
	}
	if _, err := os.Stat(filepath.Join(e.root, "/var/lib/csd/updates/staged/1.4.0")); !os.IsNotExist(err) {
		t.Fatal("old staged version kept")
	}
	v, _ := e.svc.GetVersions()
	if len(v.Staged) != 1 || v.Staged[0] != "1.5.0" {
		t.Fatal(v.Staged)
	}
	// HTTP
	rec := e.do("POST", "/agent/v1/system/update/stage", StageRequest{Path: bundleSrc, Version: "1.5.0"})
	if rec.Code != 202 {
		t.Fatal(rec.Code, rec.Body)
	}
	resp := decode[struct {
		OperationID string `json:"operation_id"`
		Job         Job    `json:"job"`
	}](t, rec)
	if resp.OperationID == "" || resp.Job.Kind != KindStage {
		t.Fatalf("%+v", resp)
	}
	e.waitJob(resp.OperationID)
	if rec := e.do("POST", "/agent/v1/system/update/stage", `{"bogus":1}`); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func TestStageRejects(t *testing.T) {
	tests := []struct {
		name  string
		setup func(e *env) StageRequest
		code  contracts.ErrorCode
	}{
		{"bad version", func(e *env) StageRequest { return StageRequest{Path: bundleSrc, Version: "current"} }, contracts.ErrInvalid},
		{"relative path", func(e *env) StageRequest { return StageRequest{Path: "x", Version: "1"} }, contracts.ErrInvalid},
		{"outside roots", func(e *env) StageRequest { return StageRequest{Path: "/etc", Version: "1"} }, contracts.ErrInvalid},
		{"root itself", func(e *env) StageRequest { return StageRequest{Path: "/var/lib/csd/updates/staging", Version: "1"} }, contracts.ErrInvalid},
		{"bad files entry", func(e *env) StageRequest {
			return StageRequest{Path: bundleSrc, Version: "1", Files: map[string]string{"../x": strings.Repeat("a", 64)}}
		}, contracts.ErrInvalid},
		{"bad hash", func(e *env) StageRequest {
			return StageRequest{Path: bundleSrc, Version: "1", Files: map[string]string{"x": "zz"}}
		}, contracts.ErrInvalid},
		{"missing dir", func(e *env) StageRequest { return StageRequest{Path: bundleSrc, Version: "1"} }, contracts.ErrInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _ := newEnv(t)
			_, err := e.svc.Stage(tt.setup(e))
			wantCode(t, err, tt.code)
		})
	}
	e, _ := newEnv(t)
	e.svc.cfg.StageSourceRoots = append(e.svc.cfg.StageSourceRoots, "/var/lib/csd/updates")
	_, err := e.svc.Stage(StageRequest{Path: "/var/lib/csd/updates/staged/x", Version: "1"})
	wantCode(t, err, contracts.ErrInvalid)
	tooMany := map[string]string{}
	for i := 0; i <= MaxStageFiles; i++ {
		tooMany["f"+strings.Repeat("x", i%50)+string(rune('a'+i%26))+hex.EncodeToString([]byte{byte(i), byte(i >> 8)})] = strings.Repeat("a", 64)
	}
	_, err = e.svc.Stage(StageRequest{Path: bundleSrc, Version: "1", Files: tooMany})
	wantCode(t, err, contracts.ErrInvalid)
}

// stageFail runs a stage job that must fail with msg.
func stageFail(t *testing.T, e *env, req StageRequest, msg string) {
	t.Helper()
	j, err := e.svc.Stage(req)
	if err != nil {
		t.Fatal(err)
	}
	got := e.waitJob(j.ID)
	if got.State != JobFailed || !strings.Contains(got.Error.Message, msg) {
		t.Fatalf("want %q, got %+v", msg, got.Error)
	}
	names, _ := os.ReadDir(filepath.Join(e.root, "/var/lib/csd/updates/staged"))
	for _, n := range names {
		t.Fatalf("leftover %s", n.Name())
	}
}

func TestStageJobFailures(t *testing.T) {
	t.Run("missing layout", func(t *testing.T) {
		e, _ := newEnv(t)
		f := bundleFiles("1")
		delete(f, "bin/csdctl")
		delete(f, "deploy/systemd/csd.target")
		delete(f, "scripts/csd-escalate.sh")
		e.writeBundle(f)
		stageFail(t, e, StageRequest{Path: bundleSrc, Version: "1"}, "missing bin/csdctl, deploy/systemd/csd.target, scripts/csd-escalate.sh")
	})
	t.Run("symlink", func(t *testing.T) {
		e, _ := newEnv(t)
		e.writeBundle(bundleFiles("1"))
		_ = os.Symlink("/etc/shadow", filepath.Join(e.root, bundleSrc, "bin/evil"))
		stageFail(t, e, StageRequest{Path: bundleSrc, Version: "1"}, "symlink")
	})
	t.Run("bad name", func(t *testing.T) {
		e, _ := newEnv(t)
		f := bundleFiles("1")
		f["bin/we ird"] = "x"
		e.writeBundle(f)
		stageFail(t, e, StageRequest{Path: bundleSrc, Version: "1"}, "unsupported file name")
	})
	t.Run("version mismatch", func(t *testing.T) {
		e, _ := newEnv(t)
		e.writeBundle(bundleFiles("2.0"))
		stageFail(t, e, StageRequest{Path: bundleSrc, Version: "1"}, "does not match")
	})
	t.Run("hash mismatch", func(t *testing.T) {
		e, _ := newEnv(t)
		f := bundleFiles("")
		e.writeBundle(f)
		want := map[string]string{}
		for p := range f {
			want[p] = sum("other")
		}
		stageFail(t, e, StageRequest{Path: bundleSrc, Version: "1", Files: want}, "sha256 mismatch")
	})
	t.Run("listed but absent", func(t *testing.T) {
		e, _ := newEnv(t)
		f := bundleFiles("")
		e.writeBundle(f)
		want := map[string]string{"extra": sum("")}
		for p, c := range f {
			want[p] = sum(c)
		}
		stageFail(t, e, StageRequest{Path: bundleSrc, Version: "1", Files: want}, "not in the bundle")
	})
	t.Run("unlisted", func(t *testing.T) {
		e, _ := newEnv(t)
		f := bundleFiles("")
		e.writeBundle(f)
		want := map[string]string{}
		for p, c := range f {
			if p != "ARCH" {
				want[p] = sum(c)
			}
		}
		stageFail(t, e, StageRequest{Path: bundleSrc, Version: "1", Files: want}, "unlisted file ARCH")
	})
	t.Run("too deep", func(t *testing.T) {
		e, _ := newEnv(t)
		f := bundleFiles("")
		f["a/b/c/d/e/f/g/h/i/j/k"] = "x"
		e.writeBundle(f)
		stageFail(t, e, StageRequest{Path: bundleSrc, Version: "1"}, "too deep")
	})
}

func TestStageSourceIsSymlink(t *testing.T) {
	e, _ := newEnv(t)
	e.writeBundle(bundleFiles(""))
	_ = os.Symlink(filepath.Join(e.root, bundleSrc), filepath.Join(e.root, "/var/lib/csd/updates/staging/link"))
	_, err := e.svc.Stage(StageRequest{Path: "/var/lib/csd/updates/staging/link", Version: "1"})
	wantCode(t, err, contracts.ErrInvalid)
	// a symlink in a middle component is refused too
	writeTree(t, filepath.Join(e.root, "/elsewhere/core"), bundleFiles(""), 0o644)
	_ = os.Symlink(filepath.Join(e.root, "/elsewhere"), filepath.Join(e.root, "/var/lib/csd/updates/staging/mid"))
	_, err = e.svc.Stage(StageRequest{Path: "/var/lib/csd/updates/staging/mid/core", Version: "1"})
	wantCode(t, err, contracts.ErrInvalid)
	if err := e.svc.realDir("/nowhere/x"); err == nil {
		t.Fatal("outside roots")
	}
}

func (e *env) installLayout() {
	e.fs.MkdirAll("/usr/lib/csd/1.4.0", 0o755)
	e.fs.MkdirAll("/usr/lib/csd/1.3.0", 0o755)
	e.fs.MkdirAll("/usr/lib/csd/1.2.0.tmp.42", 0o755)
	e.fs.MkdirAll("/usr/lib/csd/recovery", 0o755)
	e.fs.Set("/usr/lib/csd/recovery/VERSION", "1.3.0\n")
	e.fs.Set("/usr/lib/csd/README", "file")
	e.fs.Symlink("/usr/lib/csd/current", "1.4.0")
	e.fs.Symlink("/usr/lib/csd/previous", "/usr/lib/csd/1.3.0/")
}

func TestGetVersions(t *testing.T) {
	e, _ := newEnv(t)
	v, err := e.svc.GetVersions()
	if err != nil || v.Current != "" || len(v.Installed) != 0 {
		t.Fatalf("%+v %v", v, err)
	}
	e.installLayout()
	rec := e.do("GET", "/agent/v1/system/versions", nil)
	v = decode[Versions](t, rec)
	if v.Current != "1.4.0" || v.Previous != "1.3.0" || strings.Join(v.Installed, ",") != "1.3.0,1.4.0" || v.Recovery != "1.3.0" {
		t.Fatalf("%+v", v)
	}
}

func (e *env) stageReady(v string) {
	writeTree(e.t, filepath.Join(e.root, "/var/lib/csd/updates/staged", v), map[string]string{stagedMeta: "{}"}, 0o600)
}

func TestActivate(t *testing.T) {
	e, ch := newEnv(t)
	e.installLayout()
	_, err := e.svc.Activate(context.Background(), ActivateRequest{Version: "1.5.0"})
	wantCode(t, err, contracts.ErrNotFound)
	_, err = e.svc.Activate(context.Background(), ActivateRequest{Version: "../x"})
	wantCode(t, err, contracts.ErrInvalid)
	_, err = e.svc.Activate(context.Background(), ActivateRequest{Version: "1.5.0", HealthTimeout: contracts.Duration(time.Second)})
	wantCode(t, err, contracts.ErrInvalid)
	e.stageReady("1.5.0")
	// maintenance flag of a live installer blocks
	e.fs.Set("/var/lib/csd/watchdog/maintenance", "4242 boot-1\n")
	e.fs.MkdirAll("/proc/4242", 0o755)
	_, err = e.svc.Activate(context.Background(), ActivateRequest{Version: "1.5.0"})
	wantCode(t, err, contracts.ErrConflict)

	ch.on("systemctl show --no-pager -p LoadState", unitShow(showRunning, showOK))
	ch.on("systemd-run", systest.Output(""))
	rec := e.do("POST", "/agent/v1/system/update/activate", ActivateRequest{Version: "1.5.0", HealthTimeout: contracts.Duration(90 * time.Second), Force: true})
	if rec.Code != 202 {
		t.Fatal(rec.Code, rec.Body)
	}
	id := decode[struct {
		OperationID string `json:"operation_id"`
	}](t, rec).OperationID
	var unit string
	for _, l := range e.lines() {
		if strings.HasPrefix(l, "systemd-run --unit=csd-update-") {
			unit = strings.TrimPrefix(strings.Fields(l)[1], "--unit=")
			want := "systemd-run --unit=" + unit + " --description=csd upgrade to 1.5.0 --property=RemainAfterExit=yes --no-ask-password --quiet -- " +
				"/usr/local/sbin/csd-install --upgrade --from /var/lib/csd/updates/staged/1.5.0 --version-label 1.5.0 --health-timeout 90"
			if l != want {
				t.Fatalf("golden\n got %s\nwant %s", l, want)
			}
		}
	}
	if unit == "" {
		t.Fatal("no systemd-run")
	}
	// installer switched current
	e.fs.Symlink("/usr/lib/csd/current", "1.5.0")
	got := e.waitJob(id)
	if got.State != JobSucceeded || !strings.Contains(string(got.Result), `"current":"1.5.0"`) {
		t.Fatalf("%+v %s", got.Error, got.Result)
	}
	if _, err := os.Stat(filepath.Join(e.root, "/var/lib/csd/updates/staged/1.5.0")); !os.IsNotExist(err) {
		t.Fatal("staged copy kept after success")
	}
	if rec := e.do("POST", "/agent/v1/system/update/activate", "{"); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func TestActivateCurrentMismatch(t *testing.T) {
	e, ch := newEnv(t)
	e.installLayout()
	e.stageReady("1.5.0")
	ch.on("systemctl show --no-pager -p LoadState", unitShow(showOK))
	j, err := e.svc.Activate(context.Background(), ActivateRequest{Version: "1.5.0"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(e.lines(), "\n"), "--health-timeout 180") {
		t.Fatal("default health timeout")
	}
	got := e.waitJob(j.ID)
	if got.State != JobFailed || !strings.Contains(got.Error.Message, "current is 1.4.0") {
		t.Fatalf("%+v", got.Error)
	}
	// "+hash" suffix of the installer counts as the version
	e2, ch2 := newEnv(t)
	e2.installLayout()
	e2.stageReady("1.5.0")
	e2.fs.Symlink("/usr/lib/csd/current", "1.5.0+abcd1234")
	ch2.on("systemctl show --no-pager -p LoadState", unitShow(showOK))
	j, _ = e2.svc.Activate(context.Background(), ActivateRequest{Version: "1.5.0"})
	if got := e2.waitJob(j.ID); got.State != JobSucceeded {
		t.Fatalf("%+v", got.Error)
	}
}

func TestRollback(t *testing.T) {
	e, ch := newEnv(t)
	_, err := e.svc.Rollback(context.Background(), RollbackRequest{})
	wantCode(t, err, contracts.ErrConflict)
	e.installLayout()
	_, err = e.svc.Rollback(context.Background(), RollbackRequest{To: "1.0.0"})
	wantCode(t, err, contracts.ErrInvalid)
	e.fs.Set("/var/lib/csd/watchdog/maintenance", "4242 boot-1\n")
	e.fs.MkdirAll("/proc/4242", 0o755)
	if rec := e.do("POST", "/agent/v1/system/update/rollback", RollbackRequest{}); rec.Code != 409 {
		t.Fatal(rec.Code)
	}
	ch.on("systemctl show --no-pager -p LoadState", unitShow(showOK))
	rec := e.do("POST", "/agent/v1/system/update/rollback", RollbackRequest{To: "1.3.0", Force: true})
	if rec.Code != 202 {
		t.Fatal(rec.Code, rec.Body)
	}
	found := false
	for _, l := range e.lines() {
		if strings.HasPrefix(l, "systemd-run --unit=csd-rollback-") && strings.HasSuffix(l, "--description=csd rollback to 1.3.0 --property=RemainAfterExit=yes --no-ask-password --quiet -- /usr/local/sbin/csd-install --rollback") {
			found = true
		}
	}
	if !found {
		t.Fatal(e.lines())
	}
	id := decode[struct {
		OperationID string `json:"operation_id"`
	}](t, rec).OperationID
	if got := e.waitJob(id); got.State != JobSucceeded || got.Params["to"] != "1.3.0" {
		t.Fatalf("%+v", got)
	}
	if rec := e.do("POST", "/agent/v1/system/update/rollback", "{"); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func TestMaintenance(t *testing.T) {
	e, _ := newEnv(t)
	tests := []struct {
		flag string
		proc bool
		on   bool
	}{
		{"", false, false},
		{"4242 boot-1", true, true},
		{"4242 boot-1", false, false}, // dead pid
		{"4242 boot-0", true, false},  // previous boot
		{"abc boot-1", true, false},
		{"4242", true, false},
	}
	for i, tt := range tests {
		e.fs.Remove("/var/lib/csd/watchdog/maintenance")
		if tt.flag != "" {
			e.fs.Set("/var/lib/csd/watchdog/maintenance", tt.flag+"\n")
		}
		e.fs.Remove("/proc/4242/x")
		fs2 := e.fs
		if tt.proc {
			fs2.Set("/proc/4242/status", "x")
		} else {
			e.svc.deps.FS = withoutProc{e.fs}
		}
		if on, _ := e.svc.maintenance(); on != tt.on {
			t.Errorf("%d: %v", i, on)
		}
		e.svc.deps.FS = e.fs
	}
	e.fs.Remove("/proc/sys/kernel/random/boot_id")
	if e.svc.bootID() != "unknown" {
		t.Fatal("boot id fallback")
	}
	if err := e.svc.checkMaintenance(true); err != nil {
		t.Fatal(err)
	}
}

// withoutProc hides /proc/<pid>.
type withoutProc struct{ *systest.FS }

func (w withoutProc) Stat(p string) (fi2 sys.FileInfo, err error) {
	if strings.HasPrefix(p, "/proc/4242") {
		return fi2, os.ErrNotExist
	}
	return w.FS.Stat(p)
}

func TestHealthSeconds(t *testing.T) {
	if n, _ := healthSeconds(0); n != 180 {
		t.Fatal(n)
	}
	if n, _ := healthSeconds(contracts.Duration(time.Minute)); n != 60 {
		t.Fatal(n)
	}
	if _, err := healthSeconds(contracts.Duration(time.Hour)); err == nil {
		t.Fatal("max")
	}
}
