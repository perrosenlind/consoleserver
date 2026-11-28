package system

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/bundle"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const uploads = "/var/lib/csd/updates/uploads"

// bundleFiles is a minimal valid release tree.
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

// tarEntry is a raw member of a test release tarball.
type tarEntry struct {
	name string
	typ  byte
	body string
	mode int64
	link string
}

// releaseTarball builds a gzip tar of files (below top/ when top != "") plus extra raw entries.
func releaseTarball(t *testing.T, top string, files map[string]string, extra ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	prefix := ""
	if top != "" {
		prefix = top + "/"
		_ = tw.WriteHeader(&tar.Header{Name: prefix, Typeflag: tar.TypeDir, Mode: 0o755})
	}
	_ = tw.WriteHeader(&tar.Header{Name: "pax", Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "x"}})
	for _, n := range names {
		mode := int64(0o644)
		if strings.HasSuffix(n, ".sh") {
			mode = 0o755
		}
		_ = tw.WriteHeader(&tar.Header{Name: prefix + n, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(files[n]))})
		_, _ = tw.Write([]byte(files[n]))
	}
	for _, x := range extra {
		h := &tar.Header{Name: x.name, Typeflag: x.typ, Mode: x.mode, Linkname: x.link}
		if x.typ == tar.TypeReg {
			h.Size = int64(len(x.body))
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if x.typ == tar.TypeReg {
			_, _ = tw.Write([]byte(x.body))
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	_ = gz.Close()
	return buf.Bytes()
}

// relOpts describes a test bundle.
type relOpts struct {
	version    string
	seq        uint64
	minFrom    string
	arch       string // core target arch (default linux/arm64)
	tarball    []byte // core payload (default releaseTarball of bundleFiles(version))
	successors []string
	revoked    []string
	twoCores   bool
	image      bool
	key        *bundle.SecretKey
}

// key returns the env's trusted signing key (created and trusted on first use).
func (e *env) key() *bundle.SecretKey {
	e.t.Helper()
	if e.sk == nil {
		sk, err := bundle.GenerateKey(nil)
		if err != nil {
			e.t.Fatal(err)
		}
		e.sk = sk
		e.trust(sk.Public())
	}
	return e.sk
}

func (e *env) trust(pk bundle.PublicKey) {
	e.t.Helper()
	if err := os.MkdirAll(e.trustDir, 0o755); err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.trustDir, pk.ID.String()+".pub"), pk.MarshalText(), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

// writeSigned builds a signed bundle and stores it in the upload dir as name.
func (e *env) writeSigned(name string, o relOpts) *bundle.Manifest {
	e.t.Helper()
	if o.version == "" {
		o.version = "1.5.0"
	}
	if o.arch == "" {
		o.arch = "linux/arm64"
	}
	if o.tarball == nil {
		o.tarball = releaseTarball(e.t, "csd-"+o.version+"-linux-arm64", bundleFiles(o.version))
	}
	if o.key == nil {
		o.key = e.key()
	}
	dir := e.t.TempDir()
	put := func(p string, b []byte) {
		full := filepath.Join(dir, filepath.FromSlash(p))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, b, 0o644); err != nil {
			e.t.Fatal(err)
		}
	}
	core := "payload/core/csd-" + o.version + "-linux-arm64.tar.gz"
	put(core, o.tarball)
	m := bundle.Manifest{Version: o.version, BundleID: "01JDBUNDLE" + strings.ReplaceAll(o.version, ".", ""), Channel: "stable",
		ReleaseSeq: o.seq, MinFromVersion: o.minFrom, CreatedAt: time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC),
		Targets: []bundle.Target{{Kind: bundle.KindCore, Arch: o.arch, Path: core}}, SuccessorKeys: o.successors, RevokedKeys: o.revoked}
	if o.twoCores {
		put("payload/core/other.tar.gz", o.tarball)
		m.Targets = append(m.Targets, bundle.Target{Kind: bundle.KindCore, Path: "payload/core/other.tar.gz"})
	}
	if o.image {
		put("payload/images/csd-app.oci.tar", []byte("OCI image archive"))
		m.Targets = append(m.Targets, bundle.Target{Kind: bundle.KindImages, ID: "csd-app", Arch: o.arch, Path: "payload/images/csd-app.oci.tar", Digest: "sha256:00"})
	}
	var buf bytes.Buffer
	out, err := bundle.Build(&buf, m, dir, o.key)
	if err != nil {
		e.t.Fatal(err)
	}
	writeTree(e.t, filepath.Join(e.root, uploads), map[string]string{name: buf.String()}, 0o640)
	return out
}

// stageOK stages a bundle and returns the result.
func (e *env) stageOK(req StageRequest) StageResult {
	e.t.Helper()
	j, err := e.svc.Stage(req)
	if err != nil {
		e.t.Fatal(err)
	}
	got := e.waitJob(j.ID)
	if got.State != JobSucceeded {
		e.t.Fatalf("stage failed: %+v", got.Error)
	}
	var res StageResult
	if err := json.Unmarshal(got.Result, &res); err != nil {
		e.t.Fatal(err)
	}
	return res
}

// stageFail runs a stage job that must fail with code and msg, leaving nothing behind.
func (e *env) stageFail(req StageRequest, code contracts.ErrorCode, msg string) {
	e.t.Helper()
	j, err := e.svc.Stage(req)
	if err != nil {
		e.t.Fatal(err)
	}
	got := e.waitJob(j.ID)
	if got.State != JobFailed || got.Error.Code != code || !strings.Contains(got.Error.Message, msg) {
		e.t.Fatalf("want %s %q, got %+v", code, msg, got.Error)
	}
	for _, d := range []string{"/var/lib/csd/system/staged", "/var/lib/csd/system/bundles"} {
		names, _ := os.ReadDir(filepath.Join(e.root, d))
		for _, n := range names {
			e.t.Fatalf("leftover %s/%s", d, n.Name())
		}
	}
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

func TestStageSignedBundle(t *testing.T) {
	e, _ := newEnv(t)
	e.installLayout()
	m := e.writeSigned("b1.csdb", relOpts{seq: 42})
	// a previous staged version is replaced
	writeTree(t, filepath.Join(e.root, "/var/lib/csd/system/staged/1.4.9"), map[string]string{stagedMeta: "{}"}, 0o600)
	res := e.stageOK(StageRequest{BundlePath: uploads + "/b1.csdb", Version: "1.5.0", BundleID: m.BundleID})
	files := bundleFiles("1.5.0")
	if res.Version != "1.5.0" || res.Path != "/var/lib/csd/system/staged/1.5.0" || len(res.Files) != len(files) ||
		res.Files["bin/csdctl"] != sum("ELF csdctl") || res.ReleaseSeq != 42 || res.KeyID != e.sk.ID.String() ||
		res.BundleID != m.BundleID || res.Channel != "stable" || res.Target != m.Targets[0].Path || res.TargetSHA256 != m.Targets[0].SHA256 {
		t.Fatalf("%+v", res)
	}
	dst := filepath.Join(e.root, res.Path)
	for p, want := range map[string]os.FileMode{"bin/csd-agent": 0o755, "scripts/csd-escalate.sh": 0o755, "VERSION": 0o644, stagedMeta: 0o600} {
		fi, err := os.Stat(filepath.Join(dst, p))
		if err != nil || fi.Mode().Perm() != want {
			t.Fatalf("%s: %v %v", p, fi, err)
		}
	}
	if _, err := os.Stat(filepath.Join(e.root, "/var/lib/csd/system/staged/1.4.9")); !os.IsNotExist(err) {
		t.Fatal("old staged version kept")
	}
	for _, d := range []string{"/var/lib/csd/system/bundles"} {
		if names, _ := os.ReadDir(filepath.Join(e.root, d)); len(names) != 0 {
			t.Fatalf("private bundle copy kept: %v", names)
		}
	}
	if h, ok, _ := e.svc.loadHeader("1.5.0"); !ok || h.ReleaseSeq != 42 || len(h.Manifest) == 0 {
		t.Fatalf("header %+v %v", h, ok)
	}
	info, err := e.svc.stagedInfo("1.5.0")
	if err != nil || info.ReleaseSeq != 42 {
		t.Fatalf("%+v %v", info, err)
	}
	v, _ := e.svc.GetVersions()
	if len(v.Staged) != 1 || v.Staged[0] != "1.5.0" {
		t.Fatal(v.Staged)
	}
	// HTTP; the only core target for this arch is chosen without target_id.
	rec := e.do("POST", "/agent/v1/system/update/stage", StageRequest{BundlePath: uploads + "/b1.csdb"})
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
	if got := e.waitJob(resp.OperationID); got.State != JobSucceeded {
		t.Fatalf("%+v", got.Error)
	}
	// The legacy extracted-directory request is gone.
	if rec := e.do("POST", "/agent/v1/system/update/stage", `{"path":"/var/lib/csd/updates/staging/x","version":"1"}`); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func TestStageWithoutTopDir(t *testing.T) {
	e, _ := newEnv(t)
	e.writeSigned("b.csdb", relOpts{tarball: releaseTarball(t, "", bundleFiles("1.5.0"), tarEntry{name: "./", typ: tar.TypeDir, mode: 0o755})})
	res := e.stageOK(StageRequest{BundlePath: uploads + "/b.csdb", TargetID: "payload/core/csd-1.5.0-linux-arm64.tar.gz"})
	if res.Files["bin/csd-agent"] == "" {
		t.Fatalf("%+v", res.Files)
	}
}

func TestStageRejectsRequest(t *testing.T) {
	tests := []struct {
		name string
		req  StageRequest
		code contracts.ErrorCode
	}{
		{"relative", StageRequest{BundlePath: "b.csdb"}, contracts.ErrInvalid},
		{"unclean", StageRequest{BundlePath: uploads + "/../uploads/b.csdb"}, contracts.ErrInvalid},
		{"outside upload dir", StageRequest{BundlePath: "/var/lib/csd/updates/b.csdb"}, contracts.ErrInvalid},
		{"subdirectory", StageRequest{BundlePath: uploads + "/sub/b.csdb"}, contracts.ErrInvalid},
		{"hidden name", StageRequest{BundlePath: uploads + "/.b"}, contracts.ErrInvalid},
		{"bad target", StageRequest{BundlePath: uploads + "/b.csdb", TargetID: "/etc/passwd"}, contracts.ErrInvalid},
		{"bad version", StageRequest{BundlePath: uploads + "/b.csdb", Version: "current"}, contracts.ErrInvalid},
		{"long bundle id", StageRequest{BundlePath: uploads + "/b.csdb", BundleID: strings.Repeat("x", 129)}, contracts.ErrInvalid},
		{"no upload dir", StageRequest{BundlePath: uploads + "/b.csdb"}, contracts.ErrNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _ := newEnv(t)
			_, err := e.svc.Stage(tt.req)
			wantCode(t, err, tt.code)
		})
	}
	// A symlinked component of the upload dir (csd owns updates/) is refused.
	e, _ := newEnv(t)
	_ = os.MkdirAll(filepath.Join(e.root, "/elsewhere"), 0o755)
	_ = os.MkdirAll(filepath.Join(e.root, "/var/lib/csd/updates"), 0o755)
	_ = os.Symlink(filepath.Join(e.root, "/elsewhere"), filepath.Join(e.root, uploads))
	_, err := e.svc.Stage(StageRequest{BundlePath: uploads + "/b.csdb"})
	wantCode(t, err, contracts.ErrInvalid)
}

func TestStageVerification(t *testing.T) {
	t.Run("no trusted keys", func(t *testing.T) {
		e, _ := newEnv(t)
		other, _ := bundle.GenerateKey(nil)
		e.sk = other // do not trust it
		e.writeSigned("b.csdb", relOpts{key: other})
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb"}, contracts.ErrForbidden, "no trusted update keys")
	})
	t.Run("untrusted signer", func(t *testing.T) {
		e, _ := newEnv(t)
		e.key()
		other, _ := bundle.GenerateKey(nil)
		e.writeSigned("b.csdb", relOpts{key: other})
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb"}, contracts.ErrForbidden, "not trusted")
	})
	t.Run("revoked signer", func(t *testing.T) {
		e, _ := newEnv(t)
		sk := e.key()
		_ = os.WriteFile(filepath.Join(e.trustDir, bundle.RevokedFile), []byte(sk.ID.String()+"\n"), 0o644)
		e.writeSigned("b.csdb", relOpts{})
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb"}, contracts.ErrForbidden, "revoked")
	})
	t.Run("tampered payload", func(t *testing.T) {
		e, _ := newEnv(t)
		e.writeSigned("b.csdb", relOpts{})
		p := filepath.Join(e.root, uploads, "b.csdb")
		b, _ := os.ReadFile(p)
		b[len(b)-2048] ^= 0xff // inside the payload member
		_ = os.WriteFile(p, b, 0o640)
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb"}, contracts.ErrInvalid, "verification failed")
	})
	t.Run("not a bundle", func(t *testing.T) {
		e, _ := newEnv(t)
		e.key()
		writeTree(t, filepath.Join(e.root, uploads), map[string]string{"b.csdb": "root:x:0:0::/root:/bin/sh\n"}, 0o640)
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb"}, contracts.ErrInvalid, "verification failed")
	})
	t.Run("symlinked bundle", func(t *testing.T) {
		e, _ := newEnv(t)
		e.writeSigned("real.csdb", relOpts{})
		_ = os.Symlink(filepath.Join(e.root, uploads, "real.csdb"), filepath.Join(e.root, uploads, "link.csdb"))
		e.stageFail(StageRequest{BundlePath: uploads + "/link.csdb"}, contracts.ErrInvalid, "not a regular file")
	})
	t.Run("missing bundle", func(t *testing.T) {
		e, _ := newEnv(t)
		e.writeSigned("real.csdb", relOpts{})
		e.stageFail(StageRequest{BundlePath: uploads + "/gone.csdb"}, contracts.ErrNotFound, "not found")
	})
	t.Run("broken trust dir", func(t *testing.T) {
		e, _ := newEnv(t)
		e.writeSigned("b.csdb", relOpts{})
		_ = os.WriteFile(filepath.Join(e.trustDir, "junk.pub"), []byte("junk"), 0o644)
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb"}, contracts.ErrUnavailable, "trust store")
	})
	t.Run("low space", func(t *testing.T) {
		e, _ := newEnv(t)
		e.writeSigned("b.csdb", relOpts{})
		e.free = 10
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb"}, contracts.ErrResourceLimit, "free space")
	})
}

func TestStagePolicy(t *testing.T) {
	t.Run("release_seq floor", func(t *testing.T) {
		e, _ := newEnv(t)
		e.installLayout()
		e.svc.raiseFloor(10, "1.4.0")
		e.writeSigned("old.csdb", relOpts{seq: 9})
		e.stageFail(StageRequest{BundlePath: uploads + "/old.csdb"}, contracts.ErrConflict, "anti-rollback")
		e.writeSigned("zero.csdb", relOpts{seq: 0})
		e.stageFail(StageRequest{BundlePath: uploads + "/zero.csdb"}, contracts.ErrConflict, "anti-rollback")
		e.writeSigned("same.csdb", relOpts{seq: 10})
		e.stageOK(StageRequest{BundlePath: uploads + "/same.csdb"})
	})
	t.Run("min_from_version", func(t *testing.T) {
		e, _ := newEnv(t)
		e.installLayout() // current 1.4.0
		e.writeSigned("b.csdb", relOpts{minFrom: "1.4.1"})
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb"}, contracts.ErrConflict, "requires running version 1.4.1")
		e.writeSigned("ok.csdb", relOpts{minFrom: "1.4.0"})
		e.stageOK(StageRequest{BundlePath: uploads + "/ok.csdb"})
	})
	t.Run("downgrade", func(t *testing.T) {
		e, _ := newEnv(t)
		e.installLayout()
		e.writeSigned("b.csdb", relOpts{version: "1.3.9"})
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb"}, contracts.ErrConflict, "older than the running 1.4.0")
	})
	t.Run("arch", func(t *testing.T) {
		e, _ := newEnv(t)
		e.writeSigned("b.csdb", relOpts{arch: "linux/amd64"})
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb"}, contracts.ErrInvalid, "0 core targets for linux/arm64")
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb", TargetID: "payload/core/csd-1.5.0-linux-arm64.tar.gz"}, contracts.ErrInvalid, "is for linux/amd64")
	})
	t.Run("target selection", func(t *testing.T) {
		e, _ := newEnv(t)
		e.writeSigned("b.csdb", relOpts{twoCores: true, image: true})
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb"}, contracts.ErrInvalid, "2 core targets")
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb", TargetID: "payload/nope"}, contracts.ErrInvalid, "not in the bundle manifest")
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb", TargetID: "payload/images/csd-app.oci.tar"}, contracts.ErrInvalid, "not a core target")
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb", TargetID: "payload/core/other.tar.gz", Version: "9.9.9"}, contracts.ErrInvalid, "not 9.9.9")
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb", TargetID: "payload/core/other.tar.gz", BundleID: "x"}, contracts.ErrInvalid, "bundle_id")
		e.stageOK(StageRequest{BundlePath: uploads + "/b.csdb", TargetID: "payload/core/other.tar.gz"})
	})
	t.Run("invalid version name", func(t *testing.T) {
		e, _ := newEnv(t)
		e.writeSigned("b.csdb", relOpts{version: "1.5.0+" + strings.Repeat("a", 60)})
		e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb"}, contracts.ErrInvalid, "not a valid release name")
	})
}

func TestStagePayloadRejects(t *testing.T) {
	top := "csd-1.5.0-linux-arm64"
	files := bundleFiles("1.5.0")
	tests := []struct {
		name    string
		tarball func(t *testing.T) []byte
		msg     string
	}{
		{"symlink", func(t *testing.T) []byte {
			return releaseTarball(t, top, files, tarEntry{name: top + "/bin/evil", typ: tar.TypeSymlink, link: "/etc/shadow"})
		}, "link or special file"},
		{"hardlink", func(t *testing.T) []byte {
			return releaseTarball(t, top, files, tarEntry{name: top + "/bin/evil", typ: tar.TypeLink, link: top + "/VERSION"})
		}, "link or special file"},
		{"device", func(t *testing.T) []byte {
			return releaseTarball(t, top, files, tarEntry{name: top + "/dev", typ: tar.TypeChar})
		}, "link or special file"},
		{"dotdot", func(t *testing.T) []byte {
			return releaseTarball(t, top, files, tarEntry{name: "../escape", typ: tar.TypeReg, body: "x"})
		}, "unsafe"},
		{"absolute", func(t *testing.T) []byte {
			return releaseTarball(t, top, files, tarEntry{name: "/etc/cron.d/x", typ: tar.TypeReg, body: "x"})
		}, "unsafe"},
		{"bad name", func(t *testing.T) []byte {
			return releaseTarball(t, top, files, tarEntry{name: top + "/we ird", typ: tar.TypeReg, body: "x"})
		}, "unsafe"},
		{"too deep", func(t *testing.T) []byte {
			return releaseTarball(t, top, files, tarEntry{name: top + "/a/b/c/d/e/f/g/h/i/j", typ: tar.TypeReg, body: "x"})
		}, "unsafe"},
		{"duplicate", func(t *testing.T) []byte {
			return releaseTarball(t, top, files, tarEntry{name: top + "/VERSION", typ: tar.TypeReg, body: "1.5.0\n"})
		}, "duplicate"},
		{"not gzip", func(t *testing.T) []byte { return []byte("plain text") }, "not a gzip tarball"},
		{"corrupt tar", func(t *testing.T) []byte {
			var b bytes.Buffer
			gz := gzip.NewWriter(&b)
			_, _ = gz.Write(bytes.Repeat([]byte{1}, 600))
			_ = gz.Close()
			return b.Bytes()
		}, "core payload"},
		{"missing layout", func(t *testing.T) []byte {
			f := bundleFiles("1.5.0")
			delete(f, "bin/csdctl")
			delete(f, "deploy/systemd/csd.target")
			delete(f, "scripts/csd-escalate.sh")
			return releaseTarball(t, top, f)
		}, "missing bin/csdctl, deploy/systemd/csd.target, scripts/csd-escalate.sh"},
		{"version mismatch", func(t *testing.T) []byte { return releaseTarball(t, top, bundleFiles("2.0.0")) }, "does not match"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, _ := newEnv(t)
			e.writeSigned("b.csdb", relOpts{tarball: tt.tarball(t)})
			e.stageFail(StageRequest{BundlePath: uploads + "/b.csdb"}, contracts.ErrInvalid, tt.msg)
		})
	}
}

func TestUntarCoreLimits(t *testing.T) {
	e, _ := newEnv(t)
	many := map[string]string{}
	for i := 0; i <= MaxStageFiles+1; i++ {
		many["f"+hex.EncodeToString([]byte{byte(i), byte(i >> 8)})] = ""
	}
	tb := filepath.Join(e.root, "t.tar.gz")
	_ = os.WriteFile(tb, releaseTarball(t, "", many), 0o600)
	if _, _, _, err := e.svc.untarCore(context.Background(), "/t.tar.gz", "/out"); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatal(err)
	}
	if _, _, _, err := e.svc.untarCore(context.Background(), "/missing", "/out2"); err == nil {
		t.Fatal("missing tarball")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, err := e.svc.untarCore(ctx, "/t.tar.gz", "/out3"); err == nil {
		t.Fatal("canceled")
	}
}

func TestStageStartCleansLeftovers(t *testing.T) {
	e, _ := newEnv(t)
	writeTree(t, filepath.Join(e.root, "/var/lib/csd/system/bundles"), map[string]string{".in-x.csdb": "x"}, 0o600)
	e.svc.cleanStagingTmp()
	if names, _ := os.ReadDir(filepath.Join(e.root, "/var/lib/csd/system/bundles")); len(names) != 0 {
		t.Fatal(names)
	}
}

func TestVerifyErrorMapping(t *testing.T) {
	for err, code := range map[error]contracts.ErrorCode{
		bundle.ErrUntrustedKey: contracts.ErrForbidden, bundle.ErrBadSignature: contracts.ErrForbidden,
		bundle.ErrDigestMismatch: contracts.ErrInvalid, errStopped: contracts.ErrUnavailable, os.ErrClosed: contracts.ErrInvalid,
	} {
		if c := errCode(verifyError(err)); c != code {
			t.Errorf("%v: %s", err, c)
		}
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
	writeTree(e.t, filepath.Join(e.root, "/var/lib/csd/system/staged", v), map[string]string{stagedMeta: "{}"}, 0o600)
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
	e.writeSigned("b.csdb", relOpts{seq: 7})
	e.stageOK(StageRequest{BundlePath: uploads + "/b.csdb"})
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
				"/usr/local/sbin/csd-install --upgrade --from /var/lib/csd/system/staged/1.5.0 --version-label 1.5.0 --health-timeout 90"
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
	if got.State != JobSucceeded || !strings.Contains(string(got.Result), `"current":"1.5.0"`) || got.Params["release_seq"] != "7" {
		t.Fatalf("%+v %s", got.Error, got.Result)
	}
	if _, err := os.Stat(filepath.Join(e.root, "/var/lib/csd/system/staged/1.5.0")); !os.IsNotExist(err) {
		t.Fatal("staged copy kept after success")
	}
	// The anti-rollback floor is raised and persisted.
	if e.svc.releaseFloor() != 7 || e.svc.UpdateState().ReleaseSeq != 7 {
		t.Fatal("floor", e.svc.releaseFloor())
	}
	if b, _ := e.fs.ReadFile("/var/lib/csd/system/update-state.json"); !strings.Contains(string(b), `"release_seq": 7`) {
		t.Fatalf("%s", b)
	}
	if rec := e.do("POST", "/agent/v1/system/update/activate", "{"); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
}

func TestActivateReleasePolicy(t *testing.T) {
	e, _ := newEnv(t)
	e.installLayout()
	e.writeSigned("b.csdb", relOpts{seq: 5})
	e.stageOK(StageRequest{BundlePath: uploads + "/b.csdb"})
	e.svc.raiseFloor(6, "1.4.0") // another release was activated since
	_, err := e.svc.Activate(context.Background(), ActivateRequest{Version: "1.5.0"})
	wantCode(t, err, contracts.ErrConflict)
	// unreadable STAGED.json
	writeTree(t, filepath.Join(e.root, "/var/lib/csd/system/staged/1.6.0"), map[string]string{stagedMeta: "{"}, 0o600)
	_, err = e.svc.Activate(context.Background(), ActivateRequest{Version: "1.6.0"})
	wantCode(t, err, contracts.ErrInternal)
	// The floor never goes down and survives a restart.
	e.svc.raiseFloor(3, "1.0.0")
	if e.svc.releaseFloor() != 6 {
		t.Fatal(e.svc.releaseFloor())
	}
	e.svc.update = &updateState{}
	e.svc.loadUpdateState()
	if e.svc.releaseFloor() != 6 {
		t.Fatal("floor not persisted")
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
