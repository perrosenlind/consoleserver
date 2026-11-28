package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/bundle"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

const testArch = "linux/arm64"

type fakeInstaller struct {
	mu        sync.Mutex
	calls     []string
	stageErr  error
	actErr    error
	commitErr int // number of failing commits
	rbErr     error
	stateErr  error
	trustErr  error
	trust     []TrustRequest
	onActive  func()
	onRB      func()
}

func (f *fakeInstaller) rec(s string) {
	f.mu.Lock()
	f.calls = append(f.calls, s)
	f.mu.Unlock()
}

func (f *fakeInstaller) Calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *fakeInstaller) Stage(_ context.Context, r StageRequest) (StageResult, error) {
	f.rec("stage:" + r.Version)
	if f.stageErr != nil {
		return StageResult{}, f.stageErr
	}
	if _, err := os.Stat(r.BundlePath); err != nil {
		return StageResult{}, err
	}
	return StageResult{Path: "/usr/lib/csd/" + r.Version, Version: r.Version}, nil
}

func (f *fakeInstaller) Activate(_ context.Context, r ActivateRequest) error {
	f.rec("activate:" + r.Version + ":" + r.HealthTimeoutS)
	if f.actErr != nil {
		return f.actErr
	}
	if f.onActive != nil {
		f.onActive()
	}
	return nil
}

func (f *fakeInstaller) Commit(_ context.Context, v string) error {
	f.rec("commit:" + v)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.commitErr > 0 {
		f.commitErr--
		return errors.New("commit failed")
	}
	return nil
}

func (f *fakeInstaller) Rollback(_ context.Context, r RollbackRequest) error {
	f.rec("rollback:" + r.To)
	if f.onRB != nil {
		f.onRB()
	}
	return f.rbErr
}

func (f *fakeInstaller) State(context.Context) (InstallState, error) {
	if f.stateErr != nil {
		return InstallState{}, f.stateErr
	}
	return InstallState{Current: "1.0.0", Previous: "0.9.0"}, nil
}

// trustInstaller also implements TrustUpdater.
type trustInstaller struct{ *fakeInstaller }

func (t trustInstaller) UpdateTrust(_ context.Context, r TrustRequest) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.trust = append(t.trust, r)
	return t.trustErr
}

type fakePlugins struct {
	got map[string][]byte
	err error
}

func (p *fakePlugins) InstallPackage(_ context.Context, id string, r io.Reader) (string, error) {
	if p.err != nil {
		return "", p.err
	}
	b, _ := io.ReadAll(r)
	if p.got == nil {
		p.got = map[string][]byte{}
	}
	p.got[id] = b
	return "installed " + id, nil
}

type fakeImages struct {
	paths []string
	err   error
}

func (f *fakeImages) LoadImageFromBundle(_ context.Context, bundlePath, target string) error {
	f.paths = append(f.paths, bundlePath+"#"+target)
	return f.err
}

type fakeOS struct {
	err  error
	pkgs []string
}

func (f *fakeOS) Upgradable(context.Context) ([]Package, error) {
	return []Package{{Name: "openssl", Current: "3.0.1", Candidate: "3.0.2", Security: true}}, f.err
}

func (f *fakeOS) Upgrade(_ context.Context, p []string) (OSUpgradeResult, error) {
	f.pkgs = p
	return OSUpgradeResult{Upgraded: []string{"openssl"}, RebootRequired: true}, f.err
}

// refreshOS also implements OSPackagesRefresher.
type refreshOS struct {
	fakeOS
	refreshed int
}

func (f *refreshOS) RefreshUpgradable(ctx context.Context) ([]Package, error) {
	f.refreshed++
	return f.Upgradable(ctx)
}

type eventRec struct {
	mu  sync.Mutex
	evs []contracts.Event
	err error
}

func (e *eventRec) Publish(_ context.Context, ev contracts.Event) (contracts.Event, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.evs = append(e.evs, ev)
	return ev, e.err
}

func (e *eventRec) has(typ string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, ev := range e.evs {
		if ev.Type == typ {
			return true
		}
	}
	return false
}

type env struct {
	t       *testing.T
	sk      *bundle.SecretKey
	dir     string
	version atomic.Value
	inst    *fakeInstaller
	backups atomic.Int32
	events  *eventRec
	cfg     Config
}

func newEnv(t *testing.T) *env {
	t.Helper()
	sk, err := bundle.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, sk: sk, dir: t.TempDir(), inst: &fakeInstaller{}, events: &eventRec{}}
	e.version.Store("1.0.0")
	e.cfg = Config{
		StateDir:  filepath.Join(e.dir, "updates"),
		VendorDir: filepath.Join(e.dir, "vendor"),
		Trust:     bundle.NewTrustStore(sk.Public()),
		Arch:      testArch,
		Version:   func() string { return e.version.Load().(string) },
		Installer: e.inst,
		Backup: BackupFunc(func(context.Context, string) (string, error) {
			e.backups.Add(1)
			return "/var/lib/csd/backups/x.tar.gz", nil
		}),
		Events:       e.events,
		FreeSpace:    func(string) (uint64, error) { return 1 << 40, nil },
		GateTimeout:  2 * time.Second,
		GateStable:   20 * time.Millisecond,
		GatePoll:     5 * time.Millisecond,
		RollbackWait: 300 * time.Millisecond,
	}
	return e
}

func (e *env) svc() *Service {
	e.t.Helper()
	s, err := New(e.cfg)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

// payload files by target path
type files map[string][]byte

func (e *env) bundle(m bundle.Manifest, fs files) []byte {
	e.t.Helper()
	dir := e.t.TempDir()
	for p, b := range fs {
		full := filepath.Join(dir, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, b, 0o644); err != nil {
			e.t.Fatal(err)
		}
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	}
	var buf bytes.Buffer
	if _, err := bundle.Build(&buf, m, dir, e.sk); err != nil {
		e.t.Fatal(err)
	}
	return buf.Bytes()
}

func coreBundle(e *env, version string) []byte {
	return e.bundle(bundle.Manifest{Version: version, BundleID: "B1", Targets: []bundle.Target{
		{Kind: bundle.KindCore, Arch: testArch, Path: "payload/core/arm64.tar.gz"},
		{Kind: bundle.KindCore, Arch: "linux/amd64", Path: "payload/core/amd64.tar.gz"},
	}}, files{"payload/core/arm64.tar.gz": []byte("core-arm64"), "payload/core/amd64.tar.gz": []byte("core-amd64")})
}

// tarGz builds a tar.gz of name->content (directories end in "/").
func tarGz(t *testing.T, entries map[string]string, gz bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w io.Writer = &buf
	var zw *gzip.Writer
	if gz {
		zw = gzip.NewWriter(&buf)
		w = zw
	}
	tw := tar.NewWriter(w)
	for name, content := range entries {
		if name[len(name)-1] == '/' {
			tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0o755})
			continue
		}
		tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(content))})
		tw.Write([]byte(content))
	}
	tw.Close()
	if zw != nil {
		zw.Close()
	}
	return buf.Bytes()
}

func waitJob(t *testing.T, s *Service, id string, states ...string) *Job {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		j, err := s.Job(id)
		if err != nil {
			t.Fatal(err)
		}
		for _, st := range states {
			if j.State == st {
				return j
			}
		}
		time.Sleep(2 * time.Millisecond)
	}
	j, _ := s.Job(id)
	t.Fatalf("job %s did not reach %v: %+v", id, states, j)
	return nil
}

func upload(t *testing.T, s *Service, b []byte) *Upload {
	t.Helper()
	u, err := s.Upload(context.Background(), bytes.NewReader(b), int64(len(b)), "upload", true)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}
