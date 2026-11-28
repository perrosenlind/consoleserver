package plugin

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type pkgSpec struct {
	id, version string
	caps        string // YAML flow mapping, e.g. "{serial.read: true}"
	eps         string // YAML flow list
	wasm        []byte
	data        map[string]string
	sign        ed25519.PrivateKey
	extraYAML   string
}

func (p pkgSpec) dir(t *testing.T) string {
	t.Helper()
	if p.version == "" {
		p.version = "1.0.0"
	}
	if p.caps == "" {
		p.caps = "{}"
	}
	if p.eps == "" {
		p.eps = "[fingerprinter]"
	}
	if p.wasm == nil {
		p.wasm = okEnvelopeModule("1")
	}
	d := t.TempDir()
	var data []string
	for name, body := range p.data {
		data = append(data, name)
		os.MkdirAll(filepath.Dir(filepath.Join(d, name)), 0o755)
		os.WriteFile(filepath.Join(d, name), []byte(body), 0o644)
	}
	y := fmt.Sprintf("id: %s\nname: %s\nversion: %s\napi_version: 1\nentry: plugin.wasm\nextension_points: %s\ncapabilities: %s\n",
		p.id, p.id, p.version, p.eps, p.caps)
	if len(data) > 0 {
		y += "data: [" + strings.Join(data, ", ") + "]\n"
	}
	y += p.extraYAML
	os.WriteFile(filepath.Join(d, ManifestFile), []byte(y), 0o644)
	os.WriteFile(filepath.Join(d, "plugin.wasm"), p.wasm, 0o644)
	if p.sign != nil {
		if err := SignDir(d, p.sign); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func (p pkgSpec) tgz(t *testing.T) []byte {
	t.Helper()
	return tarDir(t, p.dir(t))
}

func tarDir(t *testing.T, dir string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		b, _ := os.ReadFile(p)
		tw.WriteHeader(&tar.Header{Name: filepath.ToSlash(rel), Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg})
		tw.Write(b)
		return nil
	})
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

type mgrEnv struct {
	m      *Manager
	dir    string
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	events *fakeEvents
	cfg    Config
}

func newMgr(t *testing.T, mod func(*Config)) *mgrEnv {
	t.Helper()
	pub, priv := newKey(t)
	env := &mgrEnv{dir: t.TempDir(), pub: pub, priv: priv, events: &fakeEvents{}}
	cfg := Config{Dir: env.dir, Trust: NewTrustStore(pub), AllowUnsigned: true,
		Engine:   EngineConfig{CacheDir: sharedCache},
		Services: HostServices{Events: env.events, Logger: quietLogger(), FileRoot: t.TempDir()}}
	if mod != nil {
		mod(&cfg)
	}
	env.cfg = cfg
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close(context.Background()) })
	env.m = m
	return env
}

func wantCode(t *testing.T, err error, code contracts.ErrorCode) {
	t.Helper()
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != code {
		t.Fatalf("want %s, got %v", code, err)
	}
}

func callInt(t *testing.T, m *Manager, id string) int {
	t.Helper()
	l := m.Loaded(id)
	if l == nil {
		t.Fatalf("%s not loaded", id)
	}
	var n int
	if err := l.Call(context.Background(), "f", nil, &n, CallOptions{}); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestNewManagerErrors(t *testing.T) {
	if _, err := NewManager(Config{}); err == nil {
		t.Fatal("empty dir accepted")
	}
	f := filepath.Join(t.TempDir(), "file")
	os.WriteFile(f, nil, 0o644)
	if _, err := NewManager(Config{Dir: f}); err == nil {
		t.Fatal("file as dir")
	}
}

func TestInstallSignaturePolicy(t *testing.T) {
	env := newMgr(t, func(c *Config) { c.AllowUnsigned = false })
	ctx := context.Background()
	_, err := env.m.Install(ctx, bytes.NewReader(pkgSpec{id: "sig.unsigned"}.tgz(t)))
	wantCode(t, err, contracts.ErrForbidden)

	_, other := newKey(t)
	_, err = env.m.Install(ctx, bytes.NewReader(pkgSpec{id: "sig.untrusted", sign: other}.tgz(t)))
	wantCode(t, err, contracts.ErrForbidden)

	in, err := env.m.Install(ctx, bytes.NewReader(pkgSpec{id: "sig.ok", sign: env.priv}.tgz(t)))
	if err != nil || !in.Signature.Signed || in.Signature.KeyID != KeyID(env.pub) {
		t.Fatal(in, err)
	}

	// Tampered package: invalid signature is always rejected.
	d := pkgSpec{id: "sig.tampered", sign: env.priv}.dir(t)
	os.WriteFile(filepath.Join(d, "plugin.wasm"), initModule(false, "2"), 0o644)
	env2 := newMgr(t, nil) // AllowUnsigned = true
	env2.m.cfg.Trust = NewTrustStore(env.pub)
	_, err = env2.m.Install(ctx, bytes.NewReader(tarDir(t, d)))
	wantCode(t, err, contracts.ErrForbidden)

	// Unsigned allowed by policy -> flagged.
	in, err = env2.m.Install(ctx, bytes.NewReader(pkgSpec{id: "sig.flagged"}.tgz(t)))
	if err != nil || in.Signature.Signed || in.Signature.Warning != "unsigned" || !strings.Contains(strings.Join(in.Permissions.Warnings, ","), "unsigned") {
		t.Fatal(in, err)
	}
}

func TestInstallValidation(t *testing.T) {
	env := newMgr(t, nil)
	ctx := context.Background()
	for name, data := range map[string][]byte{
		"bad_manifest": pkgSpec{id: "BAD ID"}.tgz(t),
		"bad_wasm":     pkgSpec{id: "x.badwasm", wasm: []byte("nope")}.tgz(t),
		"not_archive":  []byte("hello world"),
		"missing_data": func() []byte {
			d := pkgSpec{id: "x.data", data: map[string]string{"d.txt": "x"}}.dir(t)
			os.Remove(filepath.Join(d, "d.txt"))
			return tarDir(t, d)
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := env.m.Install(ctx, bytes.NewReader(data))
			if err == nil {
				t.Fatal("accepted")
			}
			if st, _ := toAPIError(err); st != 400 {
				t.Fatalf("status %d for %v", st, err)
			}
		})
	}
	if len(env.m.List()) != 0 {
		t.Fatal("failed installs left records")
	}
	ents, _ := os.ReadDir(filepath.Join(env.dir, ".staging"))
	if len(ents) != 0 {
		t.Fatalf("staging not cleaned: %v", ents)
	}
}

func TestLifecycleApproveEnableDisableRemove(t *testing.T) {
	env := newMgr(t, nil)
	ctx := context.Background()
	in, err := env.m.Install(ctx, bytes.NewReader(pkgSpec{id: "life.cycle", caps: "{serial.read: true}", data: map[string]string{"rules.yaml": "r: 1"}}.tgz(t)))
	if err != nil {
		t.Fatal(err)
	}
	if in.Status != StatusPendingApproval || in.Approved || in.Enabled || in.Source != "upload" {
		t.Fatalf("%+v", in)
	}
	_, err = env.m.Install(ctx, bytes.NewReader(pkgSpec{id: "life.cycle"}.tgz(t)))
	wantCode(t, err, contracts.ErrConflict)

	_, err = env.m.Enable(ctx, "life.cycle")
	wantCode(t, err, contracts.ErrApprovalRequired)
	_, err = env.m.Approve(ctx, "life.cycle", "9.9.9")
	wantCode(t, err, contracts.ErrConflict)
	in, err = env.m.Approve(ctx, "life.cycle", "1.0.0")
	if err != nil || in.Status != StatusDisabled || !in.Granted.SerialRead {
		t.Fatal(in, err)
	}
	in, err = env.m.Enable(ctx, "life.cycle")
	if err != nil || in.Status != StatusEnabled || in.Stats == nil || in.Stats.Instantiations != 1 {
		t.Fatal(in, err)
	}
	if _, err := env.m.Enable(ctx, "life.cycle"); err != nil { // idempotent
		t.Fatal(err)
	}
	if n := callInt(t, env.m, "life.cycle"); n != 1 {
		t.Fatal(n)
	}
	if fps := env.m.Fingerprinters(); len(fps) != 1 || fps[0].PluginID != "life.cycle" {
		t.Fatal(fps)
	}
	b, err := env.m.DataFile("life.cycle", "rules.yaml")
	if err != nil || string(b) != "r: 1" {
		t.Fatal(b, err)
	}
	_, err = env.m.DataFile("life.cycle", "other")
	wantCode(t, err, contracts.ErrNotFound)

	in, err = env.m.Disable(ctx, "life.cycle")
	if err != nil || in.Status != StatusDisabled || env.m.Loaded("life.cycle") != nil {
		t.Fatal(in, err)
	}
	if err := env.m.Remove(ctx, "life.cycle"); err != nil {
		t.Fatal(err)
	}
	_, err = env.m.Get("life.cycle")
	wantCode(t, err, contracts.ErrNotFound)
	if _, err := os.Stat(filepath.Join(env.dir, "life.cycle")); !os.IsNotExist(err) {
		t.Fatal("dir not removed")
	}
	for _, f := range []func() error{
		func() error { _, err := env.m.Enable(ctx, "nope"); return err },
		func() error { _, err := env.m.Disable(ctx, "nope"); return err },
		func() error { _, err := env.m.Approve(ctx, "nope", ""); return err },
		func() error { _, err := env.m.Rollback(ctx, "nope"); return err },
		func() error {
			_, err := env.m.Update(ctx, "nope", bytes.NewReader(pkgSpec{id: "nope"}.tgz(t)))
			return err
		},
		func() error { return env.m.Remove(ctx, "nope") },
		func() error { _, err := env.m.DataFile("nope", "x"); return err },
	} {
		wantCode(t, f(), contracts.ErrNotFound)
	}
}

func TestUpdateAtomicSwapAndRollback(t *testing.T) {
	env := newMgr(t, nil)
	ctx := context.Background()
	id := "upd.swap"
	if _, err := env.m.Install(ctx, bytes.NewReader(pkgSpec{id: id, wasm: initModule(false, "1")}.tgz(t))); err != nil {
		t.Fatal(err)
	}
	if _, err := env.m.Enable(ctx, id); err != nil {
		t.Fatal(err)
	}
	_, err := env.m.Update(ctx, id, bytes.NewReader(pkgSpec{id: id, wasm: initModule(false, "1")}.tgz(t)))
	wantCode(t, err, contracts.ErrConflict) // identical content

	_, err = env.m.Update(ctx, id, bytes.NewReader(pkgSpec{id: "other.id", version: "2.0.0"}.tgz(t)))
	wantCode(t, err, contracts.ErrInvalid)

	// v2: no escalation -> swapped immediately.
	in, err := env.m.Update(ctx, id, bytes.NewReader(pkgSpec{id: id, version: "2.0.0", wasm: initModule(false, "2")}.tgz(t)))
	if err != nil || in.Version != "2.0.0" || in.Status != StatusEnabled || in.PreviousVersion == "" {
		t.Fatal(in, err)
	}
	if n := callInt(t, env.m, id); n != 2 {
		t.Fatal("v2 not serving", n)
	}

	// v3 traps at _initialize -> automatic rollback to v2.
	_, err = env.m.Update(ctx, id, bytes.NewReader(pkgSpec{id: id, version: "3.0.0", wasm: initModule(true, "3")}.tgz(t)))
	wantCode(t, err, contracts.ErrUnavailable)
	in, _ = env.m.Get(id)
	if in.Version != "2.0.0" || in.Status != StatusEnabled {
		t.Fatalf("after failed update: %+v", in)
	}
	if n := callInt(t, env.m, id); n != 2 {
		t.Fatal("rollback not serving v2", n)
	}
	vers, _ := os.ReadDir(filepath.Join(env.dir, id, "versions"))
	if len(vers) != 2 {
		t.Fatalf("versions: %v", vers)
	}

	// Manual rollback to v1 and forward again.
	in, err = env.m.Rollback(ctx, id)
	if err != nil || in.Version != "1.0.0" {
		t.Fatal(in, err)
	}
	if n := callInt(t, env.m, id); n != 1 {
		t.Fatal(n)
	}
	in, err = env.m.Rollback(ctx, id)
	if err != nil || in.Version != "2.0.0" {
		t.Fatal(in, err)
	}

	// v4 then v5: the oldest version dir is pruned (current + previous kept).
	for i, v := range []string{"4.0.0", "5.0.0"} {
		if _, err := env.m.Update(ctx, id, bytes.NewReader(pkgSpec{id: id, version: v, wasm: initModule(false, fmt.Sprint(4+i))}.tgz(t))); err != nil {
			t.Fatal(err)
		}
	}
	vers, _ = os.ReadDir(filepath.Join(env.dir, id, "versions"))
	if len(vers) != 2 {
		t.Fatalf("versions not pruned: %v", vers)
	}

	// Restart persistence: a new manager on the same dir resumes v5 enabled.
	_ = env.m.Close(ctx)
	m2, err := NewManager(env.cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close(ctx)
	if err := m2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	in, err = m2.Get(id)
	if err != nil || in.Version != "5.0.0" || in.Status != StatusEnabled {
		t.Fatal(in, err)
	}
	if n := callInt(t, m2, id); n != 5 {
		t.Fatal(n)
	}
}

func TestRollbackWithoutPrevious(t *testing.T) {
	env := newMgr(t, nil)
	ctx := context.Background()
	if _, err := env.m.Install(ctx, bytes.NewReader(pkgSpec{id: "rb.none"}.tgz(t))); err != nil {
		t.Fatal(err)
	}
	_, err := env.m.Rollback(ctx, "rb.none")
	wantCode(t, err, contracts.ErrConflict)
}

func TestUpdateEscalationRequiresReapproval(t *testing.T) {
	env := newMgr(t, nil)
	ctx := context.Background()
	id := "upd.esc"
	if _, err := env.m.Install(ctx, bytes.NewReader(pkgSpec{id: id, caps: "{serial.read: true}", wasm: initModule(false, "1")}.tgz(t))); err != nil {
		t.Fatal(err)
	}
	env.m.Approve(ctx, id, "")
	if _, err := env.m.Enable(ctx, id); err != nil {
		t.Fatal(err)
	}
	in, err := env.m.Update(ctx, id, bytes.NewReader(pkgSpec{id: id, version: "2.0.0", caps: "{serial.write: true}", wasm: initModule(false, "2")}.tgz(t)))
	if err != nil {
		t.Fatal(err)
	}
	if in.Status != StatusUpdatePendingApproval || in.Version != "1.0.0" || in.PendingUpdate == nil ||
		in.PendingUpdate.Version != "2.0.0" || strings.Join(in.PendingUpdate.Escalations, ",") != "serial.write" {
		t.Fatalf("%+v", in)
	}
	if n := callInt(t, env.m, id); n != 1 {
		t.Fatal("old version must keep running", n)
	}
	// A second pending update replaces the first.
	in, err = env.m.Update(ctx, id, bytes.NewReader(pkgSpec{id: id, version: "2.1.0", caps: "{serial.write: true}", wasm: initModule(false, "21")}.tgz(t)))
	if err != nil || in.PendingUpdate.Version != "2.1.0" {
		t.Fatal(in, err)
	}
	_, err = env.m.Approve(ctx, id, "2.0.0")
	wantCode(t, err, contracts.ErrConflict)

	// Restart keeps the pending update.
	_ = env.m.Close(ctx)
	m2, _ := NewManager(env.cfg)
	defer m2.Close(ctx)
	m2.Start(ctx)
	in, _ = m2.Get(id)
	if in.PendingUpdate == nil || in.PendingUpdate.Version != "2.1.0" {
		t.Fatalf("pending lost: %+v", in)
	}
	in, err = m2.Approve(ctx, id, "2.1.0")
	if err != nil || in.Version != "2.1.0" || in.Status != StatusEnabled || in.PendingUpdate != nil || !in.Granted.SerialWrite || in.Granted.SerialRead {
		t.Fatal(in, err)
	}
	if n := callInt(t, m2, id); n != 21 {
		t.Fatal(n)
	}
	// Rolling back to v1 needs serial.read, which is no longer granted.
	_, err = m2.Rollback(ctx, id)
	wantCode(t, err, contracts.ErrApprovalRequired)
}

func TestApprovePendingUpdateFailsAndRollsBack(t *testing.T) {
	env := newMgr(t, nil)
	ctx := context.Background()
	id := "upd.escfail"
	env.m.Install(ctx, bytes.NewReader(pkgSpec{id: id, wasm: initModule(false, "1")}.tgz(t)))
	env.m.Enable(ctx, id)
	if _, err := env.m.Update(ctx, id, bytes.NewReader(pkgSpec{id: id, version: "2.0.0", caps: "{serial.read: true}", wasm: initModule(true, "2")}.tgz(t))); err != nil {
		t.Fatal(err)
	}
	_, err := env.m.Approve(ctx, id, "")
	wantCode(t, err, contracts.ErrUnavailable)
	in, _ := env.m.Get(id)
	if in.Version != "1.0.0" || in.Status != StatusEnabled || in.PendingUpdate != nil || in.Granted.SerialRead {
		t.Fatalf("%+v", in)
	}
}

func TestStartRecordsLoadErrors(t *testing.T) {
	env := newMgr(t, nil)
	ctx := context.Background()
	id := "start.err"
	env.m.Install(ctx, bytes.NewReader(pkgSpec{id: id, wasm: initModule(false, "1")}.tgz(t)))
	env.m.Enable(ctx, id)
	env.m.Close(ctx)
	// Corrupt the installed module and add junk to the plugin root.
	in, _ := env.m.Get(id)
	_ = in
	vers, _ := os.ReadDir(filepath.Join(env.dir, id, "versions"))
	os.WriteFile(filepath.Join(env.dir, id, "versions", vers[0].Name(), "plugin.wasm"), initModule(true, "1"), 0o644)
	os.MkdirAll(filepath.Join(env.dir, "broken.state"), 0o755)
	os.WriteFile(filepath.Join(env.dir, "broken.state", "state.json"), []byte("{"), 0o644)
	os.MkdirAll(filepath.Join(env.dir, "wrong.id"), 0o755)
	os.WriteFile(filepath.Join(env.dir, "wrong.id", "state.json"), []byte(`{"id":"other"}`), 0o644)
	os.WriteFile(filepath.Join(env.dir, "afile"), nil, 0o644)
	m2, _ := NewManager(env.cfg)
	defer m2.Close(ctx)
	if err := m2.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if len(m2.List()) != 1 {
		t.Fatalf("%+v", m2.List())
	}
	in, _ = m2.Get(id)
	if in.Status != StatusError || in.Error == "" {
		t.Fatalf("%+v", in)
	}
	if _, err := m2.Enable(ctx, id); err == nil {
		t.Fatal("enable of broken plugin succeeded")
	}
	if in, _ := m2.Disable(ctx, id); in.Status != StatusDisabled || in.Error != "" {
		t.Fatalf("%+v", in)
	}
}

func TestInspect(t *testing.T) {
	env := newMgr(t, nil)
	ins, err := env.m.Inspect(context.Background(), bytes.NewReader(pkgSpec{id: "insp.one", caps: "{serial.write: true}"}.tgz(t)))
	if err != nil || ins.Manifest.ID != "insp.one" || ins.Permissions.MaxRisk != RiskHigh || ins.Signature.Signed {
		t.Fatal(ins, err)
	}
	if len(env.m.List()) != 0 {
		t.Fatal("inspect installed")
	}
	if _, err := env.m.Inspect(context.Background(), bytes.NewReader([]byte("x"))); err == nil {
		t.Fatal("garbage inspected")
	}
}

func TestExtensionPointAccessors(t *testing.T) {
	env := newMgr(t, nil)
	ctx := context.Background()
	specs := []pkgSpec{
		{id: "ep.all", eps: "[fingerprinter, console_to_pcap, event_parser, workflow_step, macro_step, risk_rules, mcp_tools]", caps: "{mcp.expose: true}"},
		{id: "ep.macro", eps: "[macro_step]"},
		{id: "ep.disabled", eps: "[event_parser]"},
	}
	for _, s := range specs {
		if _, err := env.m.Install(ctx, bytes.NewReader(s.tgz(t))); err != nil {
			t.Fatal(err)
		}
		env.m.Approve(ctx, s.id, "")
		if s.id != "ep.disabled" {
			if _, err := env.m.Enable(ctx, s.id); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(env.m.Fingerprinters()) != 1 || len(env.m.EventParsers()) != 1 || len(env.m.WorkflowSteps()) != 2 ||
		len(env.m.RiskRuleProviders()) != 1 || len(env.m.MCPToolProviders()) != 1 || len(env.m.PCAPConverters()) != 1 {
		t.Fatal("accessors")
	}
	conv, release, err := env.m.PCAPConverter(ctx, "ep.all")
	if err != nil || conv == nil {
		t.Fatal(err)
	}
	release()
	_, _, err = env.m.PCAPConverter(ctx, "ep.macro")
	wantCode(t, err, contracts.ErrNotFound)
	if l := env.m.List(); len(l) != 3 || l[0].ID != "ep.all" {
		t.Fatal(l)
	}
	if env.m.Engine() == nil || env.m.Loaded("missing") != nil {
		t.Fatal("engine/loaded")
	}
}

// fakeGit "clones" by copying a prepared directory.
type fakeGit struct {
	src  string
	err  error
	args [][2]string
}

func (f *fakeGit) Clone(_ context.Context, url, ref, dest string) error {
	f.args = append(f.args, [2]string{url, ref})
	if f.err != nil {
		return f.err
	}
	return os.CopyFS(dest, os.DirFS(f.src))
}

func TestInstallFromGitFake(t *testing.T) {
	fg := &fakeGit{}
	env := newMgr(t, func(c *Config) { c.Git = fg })
	ctx := context.Background()
	fg.src = pkgSpec{id: "git.fake", wasm: initModule(false, "1")}.dir(t)
	os.MkdirAll(filepath.Join(fg.src, ".git"), 0o755)
	os.WriteFile(filepath.Join(fg.src, ".git", "HEAD"), []byte("ref"), 0o644)
	in, err := env.m.InstallGit(ctx, "https://git.example/p.git", "v1")
	if err != nil || in.Source != "git:https://git.example/p.git@v1" {
		t.Fatal(in, err)
	}
	fg.src = pkgSpec{id: "git.fake", version: "2.0.0", wasm: initModule(false, "2")}.dir(t)
	in, err = env.m.UpdateGit(ctx, "git.fake", "https://git.example/p.git", "")
	if err != nil || in.Version != "2.0.0" || in.Source != "git:https://git.example/p.git" {
		t.Fatal(in, err)
	}
	_, err = env.m.InstallGit(ctx, "http://insecure.example/p.git", "")
	wantCode(t, err, contracts.ErrInvalid)
	_, err = env.m.InstallGit(ctx, "https://git.example/p.git", "--upload-pack=evil")
	wantCode(t, err, contracts.ErrInvalid)
	fg.err = errors.New("network down")
	_, err = env.m.InstallGit(ctx, "https://git.example/q.git", "")
	wantCode(t, err, contracts.ErrUnavailable)
	_, err = env.m.UpdateGit(ctx, "git.fake", "https://git.example/q.git", "")
	wantCode(t, err, contracts.ErrUnavailable)
	fg.err = nil
	fg.src = t.TempDir() // no manifest
	_, err = env.m.InstallGit(ctx, "https://git.example/empty.git", "")
	wantCode(t, err, contracts.ErrInvalid)
	fg.src = pkgSpec{id: "git.link"}.dir(t)
	os.Symlink("/etc/passwd", filepath.Join(fg.src, "link"))
	if _, err := env.m.InstallGit(ctx, "https://git.example/l.git", ""); !errors.Is(err, ErrArchive) {
		t.Fatal("symlink in checkout", err)
	}
}

func TestInstallFromGitReal(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not installed")
	}
	repo := pkgSpec{id: "git.real", wasm: initModule(false, "7")}.dir(t)
	run := func(args ...string) {
		cmd := exec.Command(git, args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("git %v: %v %s", args, err, out)
		}
	}
	run("init", "-q", "-b", "main")
	run("add", ".")
	run("commit", "-q", "-m", "init")
	run("tag", "v1.0.0")

	env := newMgr(t, func(c *Config) { c.Git = ExecGit{AllowFile: true} })
	in, err := env.m.InstallGit(context.Background(), repo, "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	env.m.Enable(context.Background(), in.ID)
	if n := callInt(t, env.m, in.ID); n != 7 {
		t.Fatal(n)
	}
	// Strict mode refuses local paths and file://.
	if err := (ExecGit{}).Clone(context.Background(), repo, "", filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("local path allowed without AllowFile")
	}
	if err := (ExecGit{AllowFile: true}).Clone(context.Background(), repo, "no-such-ref", filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("missing ref cloned")
	}
	if err := (ExecGit{Binary: "/nonexistent/git"}).Clone(context.Background(), "https://git.example/x.git", "", filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("missing binary")
	}
}

func TestValidateGitSource(t *testing.T) {
	cases := []struct {
		url, ref  string
		allowFile bool
		ok        bool
	}{
		{"https://git.example/p.git", "", false, true},
		{"https://git.example/p.git", "release/1.2", false, true},
		{"https://user:pw@git.example/p.git", "", false, false},
		{"http://git.example/p.git", "", false, false},
		{"ssh://git.example/p.git", "", false, false},
		{"git@git.example:p.git", "", false, false},
		{"-uevil", "", false, false},
		{"https://git.example/p .git", "", false, false},
		{"", "", false, false},
		{"https://git.example/p.git", "-x", false, false},
		{"https://git.example/p.git", "a..b", false, false},
		{"https://git.example/p.git", "x.lock", false, false},
		{"/srv/mirror/p.git", "", false, false},
		{"/srv/mirror/p.git", "", true, true},
		{"file:///srv/mirror/p.git", "", true, true},
		{"file:///srv/mirror/p.git", "", false, false},
		{"https://", "", false, false},
		{"%zz", "", false, false},
	}
	for _, c := range cases {
		if err := ValidateGitSource(c.url, c.ref, c.allowFile); (err == nil) != c.ok {
			t.Errorf("%q %q %v: %v", c.url, c.ref, c.allowFile, err)
		}
	}
}

func TestLimitedWriter(t *testing.T) {
	var b bytes.Buffer
	w := &limitedWriter{w: &b, n: 3}
	n, _ := w.Write([]byte("ab"))
	w.Write([]byte("cd"))
	w.Write([]byte("ef"))
	if n != 2 || b.String() != "abc" {
		t.Fatal(b.String())
	}
}
