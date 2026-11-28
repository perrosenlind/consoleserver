package system

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/bundle"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// rotationEnv stages and commits 1.5.0 from a bundle announcing next as
// successor and old as revoked.
func rotationEnv(t *testing.T) (*env, *bundle.SecretKey, *bundle.SecretKey) {
	t.Helper()
	e, _ := newEnv(t)
	e.installLayout()
	next, _ := bundle.GenerateKey(nil)
	old, _ := bundle.GenerateKey(nil)
	e.key()
	e.trust(old.Public())
	e.writeSigned("b.csdb", relOpts{seq: 3, successors: []string{next.Public().Blob()}, revoked: []string{old.ID.String()}})
	e.stageOK(StageRequest{BundlePath: uploads + "/b.csdb"})
	return e, next, old
}

func (e *env) commitVersion(v string) {
	e.t.Helper()
	e.fs.Symlink("/usr/lib/csd/current", v)
	if err := e.svc.Commit(CommitRequest{Version: v}); err != nil {
		e.t.Fatal(err)
	}
}

func TestUpdateTrustRotation(t *testing.T) {
	e, next, old := rotationEnv(t)
	// Not committed yet.
	_, err := e.svc.UpdateTrust(TrustRequest{})
	wantCode(t, err, contracts.ErrConflict)
	e.commitVersion("1.5.0")
	_, err = e.svc.UpdateTrust(TrustRequest{Version: "1.4.0"})
	wantCode(t, err, contracts.ErrConflict)
	// A key the bundle did not announce is refused.
	stranger, _ := bundle.GenerateKey(nil)
	_, err = e.svc.UpdateTrust(TrustRequest{AddKeys: []string{stranger.Public().Blob()}})
	wantCode(t, err, contracts.ErrInvalid)
	_, err = e.svc.UpdateTrust(TrustRequest{RevokeKeys: []string{stranger.ID.String()}})
	wantCode(t, err, contracts.ErrInvalid)
	_, err = e.svc.UpdateTrust(TrustRequest{AddKeys: []string{"junk"}})
	wantCode(t, err, contracts.ErrInvalid)
	_, err = e.svc.UpdateTrust(TrustRequest{RevokeKeys: []string{"zz"}})
	wantCode(t, err, contracts.ErrInvalid)
	many := make([]string, maxTrustEntries+1)
	_, err = e.svc.UpdateTrust(TrustRequest{AddKeys: many})
	wantCode(t, err, contracts.ErrInvalid)

	// Selected part: add only.
	res, err := e.svc.UpdateTrust(TrustRequest{AddKeys: []string{next.Public().Blob()}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(res.Added, ",") != next.ID.String() || len(res.Revoked) != 0 {
		t.Fatalf("%+v", res)
	}
	if _, err := os.Stat(filepath.Join(e.trustDir, next.ID.String()+".pub")); err != nil {
		t.Fatal(err)
	}
	// Over HTTP, everything else (the revocation); then idempotent.
	rec := e.do("POST", "/agent/v1/system/update/trust", TrustRequest{RevokeKeys: []string{old.ID.String()}})
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	if res := decode[TrustResult](t, rec); strings.Join(res.Revoked, ",") != old.ID.String() {
		t.Fatalf("%+v", res)
	}
	res, err = e.svc.UpdateTrust(TrustRequest{})
	if err != nil || len(res.Added)+len(res.Revoked) != 0 || len(res.Trusted) != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	ts, _ := bundle.LoadTrustDir(e.trustDir)
	if _, err := ts.Lookup(old.ID); err == nil {
		t.Fatal("old key still trusted")
	}
	if rec := e.do("POST", "/agent/v1/system/update/trust", "{"); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func TestUpdateTrustFailures(t *testing.T) {
	t.Run("signer revoked meanwhile", func(t *testing.T) {
		e, _, _ := rotationEnv(t)
		e.commitVersion("1.5.0")
		_ = os.WriteFile(filepath.Join(e.trustDir, bundle.RevokedFile), []byte(e.sk.ID.String()+"\n"), 0o644)
		_, err := e.svc.UpdateTrust(TrustRequest{})
		wantCode(t, err, contracts.ErrConflict)
	})
	t.Run("no header", func(t *testing.T) {
		e, _, _ := rotationEnv(t)
		e.commitVersion("1.5.0")
		_ = e.fs.Remove(e.svc.headerPath("1.5.0"))
		_, err := e.svc.UpdateTrust(TrustRequest{})
		wantCode(t, err, contracts.ErrNotFound)
	})
	t.Run("corrupt header", func(t *testing.T) {
		e, _, _ := rotationEnv(t)
		e.commitVersion("1.5.0")
		e.fs.Set(e.svc.headerPath("1.5.0"), "{")
		if _, err := e.svc.UpdateTrust(TrustRequest{}); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("broken trust dir", func(t *testing.T) {
		e, _, _ := rotationEnv(t)
		e.commitVersion("1.5.0")
		_ = os.WriteFile(filepath.Join(e.trustDir, "junk.pub"), []byte("junk"), 0o644)
		_, err := e.svc.UpdateTrust(TrustRequest{})
		wantCode(t, err, contracts.ErrUnavailable)
	})
	t.Run("unwritable trust dir", func(t *testing.T) {
		e, _, _ := rotationEnv(t)
		e.commitVersion("1.5.0")
		_ = os.WriteFile(filepath.Join(e.trustDir, bundle.RevokedFile), nil, 0o644)
		_ = os.Remove(filepath.Join(e.trustDir, bundle.RevokedFile))
		_ = os.Mkdir(filepath.Join(e.trustDir, bundle.RevokedFile), 0o755) // revoked is a dir now
		_, err := e.svc.UpdateTrust(TrustRequest{})
		if err == nil {
			t.Fatal("want error")
		}
	})
}

func TestRaiseFloorPrunesHeaders(t *testing.T) {
	e, _ := newEnv(t)
	e.installLayout()
	e.fs.Set(e.svc.headerPath("1.0.0"), "{}")
	e.fs.Set(e.svc.headerPath("1.4.0"), "{}")
	e.fs.Set(e.svc.headersDir()+"/notes.txt", "x")
	e.svc.raiseFloor(1, "1.5.0")
	if _, err := e.fs.ReadFile(e.svc.headerPath("1.0.0")); err == nil {
		t.Fatal("old header kept")
	}
	if _, err := e.fs.ReadFile(e.svc.headerPath("1.4.0")); err != nil {
		t.Fatal("current header pruned")
	}
}

func TestLoadImage(t *testing.T) {
	e, ch := newEnv(t)
	e.writeSigned("b.csdb", relOpts{image: true, seq: 4})
	req := ImageLoadRequest{BundlePath: uploads + "/b.csdb", TargetID: "payload/images/csd-app.oci.tar"}
	// No runtime: 501.
	rec := e.do("POST", "/agent/v1/system/images/load", req)
	if rec.Code != 501 {
		t.Fatal(rec.Code, rec.Body)
	}
	_, err := e.svc.LoadImage(ImageLoadRequest{BundlePath: uploads + "/b.csdb", TargetID: "/x"})
	wantCode(t, err, contracts.ErrInvalid)
	_, err = e.svc.LoadImage(ImageLoadRequest{BundlePath: "/etc/x", TargetID: req.TargetID})
	wantCode(t, err, contracts.ErrInvalid)

	e.runtimes["podman"] = "/usr/bin/podman"
	var archive string
	ch.on("/usr/bin/podman load -i", func(c sys.Cmd) (sys.Result, error) {
		archive = c.Args[2]
		b, err := os.ReadFile(filepath.Join(e.root, archive))
		if err != nil || string(b) != "OCI image archive" {
			t.Errorf("archive %q: %v", b, err)
		}
		return sys.Result{Stdout: []byte("Loaded image: csd-app:1.5.0\n")}, nil
	})
	rec = e.do("POST", "/agent/v1/system/images/load", req)
	if rec.Code != 202 {
		t.Fatal(rec.Code, rec.Body)
	}
	id := decode[struct {
		OperationID string `json:"operation_id"`
	}](t, rec).OperationID
	got := e.waitJob(id)
	if got.State != JobSucceeded || got.Kind != KindImages || !strings.Contains(string(got.Result), `"runtime":"podman"`) || !strings.Contains(string(got.Result), "Loaded image") {
		t.Fatalf("%+v %s", got.Error, got.Result)
	}
	if !strings.HasPrefix(archive, "/var/lib/csd/system/bundles/") {
		t.Fatal(archive)
	}
	if _, err := os.Stat(filepath.Join(e.root, archive)); !os.IsNotExist(err) {
		t.Fatal("extracted archive kept")
	}
	if rec := e.do("POST", "/agent/v1/system/images/load", "{"); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func TestLoadImageFailures(t *testing.T) {
	run := func(t *testing.T, o relOpts, target string, setup func(e *env, ch *cmdHandler), code contracts.ErrorCode, msg string) {
		t.Helper()
		e, ch := newEnv(t)
		e.runtimes["docker"] = "/usr/bin/docker"
		e.writeSigned("b.csdb", o)
		if setup != nil {
			setup(e, ch)
		}
		j, err := e.svc.LoadImage(ImageLoadRequest{BundlePath: uploads + "/b.csdb", TargetID: target})
		if err != nil {
			t.Fatal(err)
		}
		got := e.waitJob(j.ID)
		if got.State != JobFailed || got.Error.Code != code || !strings.Contains(got.Error.Message, msg) {
			t.Fatalf("want %s %q, got %+v", code, msg, got.Error)
		}
	}
	t.Run("not an image", func(t *testing.T) {
		run(t, relOpts{image: true}, "payload/core/csd-1.5.0-linux-arm64.tar.gz", nil, contracts.ErrInvalid, "not an images target")
	})
	t.Run("arch", func(t *testing.T) {
		run(t, relOpts{image: true, arch: "linux/amd64"}, "payload/images/csd-app.oci.tar", nil, contracts.ErrInvalid, "is for linux/amd64")
	})
	t.Run("anti-rollback", func(t *testing.T) {
		run(t, relOpts{image: true, seq: 1}, "payload/images/csd-app.oci.tar", func(e *env, _ *cmdHandler) { e.svc.raiseFloor(2, "x") }, contracts.ErrConflict, "anti-rollback")
	})
	t.Run("untrusted", func(t *testing.T) {
		other, _ := bundle.GenerateKey(nil)
		run(t, relOpts{image: true, key: other}, "payload/images/csd-app.oci.tar", func(e *env, _ *cmdHandler) { e.key() }, contracts.ErrForbidden, "not trusted")
	})
	t.Run("low space", func(t *testing.T) {
		run(t, relOpts{image: true}, "payload/images/csd-app.oci.tar", func(e *env, _ *cmdHandler) {
			// enough for the copy, not for the extracted image
			fi, _ := os.Stat(filepath.Join(e.root, uploads, "b.csdb"))
			_ = fi
			e.free = freeMargin + 20
		}, contracts.ErrResourceLimit, "free space")
	})
	t.Run("runtime fails", func(t *testing.T) {
		run(t, relOpts{image: true}, "payload/images/csd-app.oci.tar", func(_ *env, ch *cmdHandler) {
			ch.on("/usr/bin/docker load", systest.Fail(1, "no space left"))
		}, contracts.ErrUnavailable, "docker load failed")
	})
}

func TestStageCanceled(t *testing.T) {
	e, _ := newEnv(t)
	e.writeSigned("b.csdb", relOpts{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := e.svc.importBundle(ctx, uploads+"/b.csdb", func(string) {})
	wantCode(t, err, contracts.ErrUnavailable)
}
