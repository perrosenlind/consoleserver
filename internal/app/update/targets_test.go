package update

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/bundle"
)

func dataBundle(e *env, vendorVer string, vendor []byte) []byte {
	return e.bundle(bundle.Manifest{Version: "1.0.0", Targets: []bundle.Target{
		{Kind: bundle.KindVendorProfiles, Version: vendorVer, Path: "payload/vendor.tar.gz"},
		{Kind: bundle.KindPlugins, ID: "example-highlighter", Version: "0.3.0", Path: "payload/plugin.cspkg"},
		{Kind: bundle.KindImages, ID: "csd-app", Arch: testArch, Path: "payload/app.oci.tar"},
		{Kind: bundle.KindImages, ID: "csd-app", Arch: "linux/amd64", Path: "payload/app-amd64.oci.tar"},
	}}, files{"payload/vendor.tar.gz": vendor, "payload/plugin.cspkg": []byte("plugin-bytes"),
		"payload/app.oci.tar": []byte("image"), "payload/app-amd64.oci.tar": []byte("image64")})
}

func TestApplyDataTargets(t *testing.T) {
	e := newEnv(t)
	plugins := &fakePlugins{}
	e.cfg.Plugins = plugins
	reloads := 0
	e.cfg.Reload = func() error { reloads++; return nil }
	s := e.svc()
	s.Start(context.Background())
	vendor := tarGz(t, map[string]string{"fortinet/": "", "fortinet/profile.yaml": "id: fortinet\n", "./manifest.yaml": "v: 1\n"}, true)
	u := upload(t, s, dataBundle(e, "2026.11", vendor))
	j, err := s.Apply(context.Background(), u.ID, ApplyOptions{Confirm: true})
	if err != nil {
		t.Fatal(err)
	}
	done := waitJob(t, s, j.ID, StateSucceeded, StateFailed)
	if done.State != StateSucceeded {
		t.Fatalf("job = %+v", done)
	}
	s.Wait()
	if reloads != 1 || string(plugins.got["example-highlighter"]) != "plugin-bytes" {
		t.Fatalf("reloads=%d plugins=%v", reloads, plugins.got)
	}
	if b, err := os.ReadFile(filepath.Join(e.cfg.VendorDir, "current", "fortinet", "profile.yaml")); err != nil || string(b) != "id: fortinet\n" {
		t.Fatalf("vendor file: %v %q", err, b)
	}
	if s.vendorCurrent() != "2026.11" {
		t.Fatal("vendor current")
	}
	img := done.Targets[2]
	if img.Status != "installed" || !strings.Contains(img.Note, "docker load") {
		t.Fatalf("image target = %+v", img)
	}
	if done.Targets[3].Status != "skipped" {
		t.Fatal("other-arch image not skipped")
	}
	// Second vendor version (plain tar) with an image loader; then a third prunes the first.
	loader := &fakeImages{}
	e.cfg.Images = loader
	s2 := e.svc()
	s2.Start(context.Background())
	s2.DeleteUpload(u.ID)
	for _, v := range []string{"2026.12", "2027.01"} {
		u2 := upload(t, s2, dataBundle(e, v, tarGz(t, map[string]string{"cisco/profile.yaml": "id: cisco\n"}, false)))
		j2, _ := s2.Apply(context.Background(), u2.ID, ApplyOptions{Confirm: true})
		if d := waitJob(t, s2, j2.ID, StateSucceeded, StateFailed); d.State != StateSucceeded {
			t.Fatalf("job = %+v", d)
		}
		s2.Wait()
		s2.DeleteUpload(u2.ID)
	}
	if len(loader.paths) != 2 {
		t.Fatalf("loader = %v", loader.paths)
	}
	// The agent gets the uploaded bundle (a plain <id>.csdb directly in uploads/) and the member
	// path, never an archive the app extracted.
	for _, p := range loader.paths {
		bp, target, _ := strings.Cut(p, "#")
		if filepath.Dir(bp) != filepath.Join(e.cfg.StateDir, "uploads") || !strings.HasSuffix(bp, ".csdb") || target != "payload/app.oci.tar" {
			t.Fatalf("loader call %q", p)
		}
	}
	if ents, _ := os.ReadDir(filepath.Join(e.cfg.StateDir, "images")); len(ents) != 1 {
		t.Fatalf("images extracted for agent loads: %v", ents)
	}
	ents, _ := os.ReadDir(filepath.Join(e.cfg.VendorDir, "releases"))
	if len(ents) != 2 {
		t.Fatalf("releases not pruned: %v", ents)
	}
	// Same vendor version again: skipped in the plan.
	u3 := upload(t, s2, dataBundle(e, "2027.01", vendor))
	if u3.Plan[0].Status != "skipped" {
		t.Fatalf("plan = %+v", u3.Plan)
	}
}

func TestVendorReloadFailureReverts(t *testing.T) {
	e := newEnv(t)
	e.cfg.Plugins = &fakePlugins{}
	fail := false
	e.cfg.Reload = func() error {
		if fail {
			return errors.New("schema violation")
		}
		return nil
	}
	s := e.svc()
	s.Start(context.Background())
	good := tarGz(t, map[string]string{"a/p.yaml": "x"}, true)
	u := upload(t, s, dataBundle(e, "1.0.0", good))
	j, _ := s.Apply(context.Background(), u.ID, ApplyOptions{Confirm: true})
	waitJob(t, s, j.ID, StateSucceeded)
	s.Wait()
	s.DeleteUpload(u.ID)
	fail = true
	u = upload(t, s, dataBundle(e, "2.0.0", good))
	j, _ = s.Apply(context.Background(), u.ID, ApplyOptions{Confirm: true})
	done := waitJob(t, s, j.ID, StateFailed)
	s.Wait()
	if !strings.Contains(done.Error, "reverted") || done.Targets[0].Status != "failed" {
		t.Fatalf("job = %+v", done)
	}
	if s.vendorCurrent() != "1.0.0" {
		t.Fatalf("current = %s", s.vendorCurrent())
	}
	// First install failing: link removed.
	e2 := newEnv(t)
	e2.cfg.Plugins = &fakePlugins{}
	e2.cfg.Reload = func() error { return errors.New("bad") }
	s2 := e2.svc()
	u = upload(t, s2, dataBundle(e2, "1.0.0", good))
	j, _ = s2.Apply(context.Background(), u.ID, ApplyOptions{Confirm: true})
	waitJob(t, s2, j.ID, StateFailed)
	s2.Wait()
	if s2.vendorCurrent() != "" {
		t.Fatal("link not removed")
	}
}

func TestPluginAndImageFailures(t *testing.T) {
	e := newEnv(t)
	e.cfg.Plugins = &fakePlugins{err: errors.New("needs approval")}
	s := e.svc()
	u := upload(t, s, dataBundle(e, "1.0.0", tarGz(t, map[string]string{"a/p.yaml": "x"}, true)))
	j, _ := s.Apply(context.Background(), u.ID, ApplyOptions{Confirm: true})
	if d := waitJob(t, s, j.ID, StateFailed); !strings.HasPrefix(d.Error, "plugins") {
		t.Fatalf("job = %+v", d)
	}
	s.Wait()
	// Image loader error.
	e2 := newEnv(t)
	e2.cfg.VendorDir = ""
	e2.cfg.Images = failLoader{}
	s2 := e2.svc()
	b := e2.bundle(bundle.Manifest{Version: "1.0.0", Targets: []bundle.Target{{Kind: bundle.KindImages, ID: "csd-app", Path: "payload/i"}}}, files{"payload/i": []byte("i")})
	u2 := upload(t, s2, b)
	j2, _ := s2.Apply(context.Background(), u2.ID, ApplyOptions{Confirm: true})
	if d := waitJob(t, s2, j2.ID, StateFailed); !strings.Contains(d.Error, "load failed") {
		t.Fatalf("job = %+v", d)
	}
	s2.Wait()
	if _, err := s2.installTarget(context.Background(), u2.Path, e2.cfg.Trust, u2.Manifest, bundle.Target{Kind: "os"}); err == nil {
		t.Fatal("want unsupported kind")
	}
	if _, err := s2.installVendor(u2.Path, e2.cfg.Trust, bundle.Target{}, "1"); err == nil {
		t.Fatal("want vendor dir error")
	}
	s2.cfg.VendorDir = t.TempDir()
	for _, v := range []string{"", "../x", ".hidden"} {
		if _, err := s2.installVendor(u2.Path, e2.cfg.Trust, bundle.Target{}, v); err == nil {
			t.Fatalf("version %q accepted", v)
		}
	}
	if _, err := s2.installVendor(u2.Path, e2.cfg.Trust, bundle.Target{Path: "payload/none"}, "1"); err == nil {
		t.Fatal("want extract error")
	}
	if got := orAny(""); got != "any" {
		t.Fatal(got)
	}
}

func TestExportBackup(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "backups")
	b := ExportBackup(dir, ".tar.gz", func(_ context.Context, w io.Writer) error { _, err := w.Write([]byte("data")); return err })
	p, err := b.CreatePreUpdate(context.Background(), "pre-update-1.5.0")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(p); string(got) != "data" || !strings.HasSuffix(p, ".tar.gz") {
		t.Fatalf("%s %q", p, got)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	bad := ExportBackup(dir, "x", func(context.Context, io.Writer) error { return errors.New("export failed") })
	if _, err := bad.CreatePreUpdate(context.Background(), "l"); err == nil {
		t.Fatal("want export error")
	}
	file := filepath.Join(t.TempDir(), "f")
	os.WriteFile(file, nil, 0o644)
	if _, err := ExportBackup(filepath.Join(file, "d"), "x", nil).CreatePreUpdate(context.Background(), "l"); err == nil {
		t.Fatal("want mkdir error")
	}
}

type failLoader struct{}

func (failLoader) LoadImageFromBundle(context.Context, string, string) error {
	return errors.New("load failed")
}

// TestImageNoRuntimeFallsBackToStaging: an agent without a container runtime (501) does not fail
// the update; the verified archive is staged for a manual load instead.
func TestImageNoRuntimeFallsBackToStaging(t *testing.T) {
	e := newEnv(t)
	e.cfg.VendorDir = ""
	loader := &fakeImages{err: fmt.Errorf("%w: agent 501", ErrNoImageRuntime)}
	e.cfg.Images = loader
	s := e.svc()
	b := e.bundle(bundle.Manifest{Version: "1.0.0", Targets: []bundle.Target{{Kind: bundle.KindImages, ID: "csd-app", Path: "payload/i"}}}, files{"payload/i": []byte("img")})
	u := upload(t, s, b)
	j, _ := s.Apply(context.Background(), u.ID, ApplyOptions{Confirm: true})
	d := waitJob(t, s, j.ID, StateSucceeded, StateFailed)
	s.Wait()
	if d.State != StateSucceeded || !strings.Contains(d.Targets[0].Note, "no container runtime") || !strings.Contains(d.Targets[0].Note, "docker load") {
		t.Fatalf("job = %+v", d)
	}
	if len(loader.paths) != 1 || !strings.HasSuffix(loader.paths[0], "#payload/i") {
		t.Fatalf("loader = %v", loader.paths)
	}
	if ents, _ := os.ReadDir(filepath.Join(e.cfg.StateDir, "images")); len(ents) != 1 {
		t.Fatalf("archive not staged: %v", ents)
	}
}

func TestExtractTree(t *testing.T) {
	dir := t.TempDir()
	write := func(b []byte) string {
		p := filepath.Join(t.TempDir(), "a")
		os.WriteFile(p, b, 0o644)
		return p
	}
	rawTar := func(h *tar.Header, body []byte) []byte {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		tw.WriteHeader(h)
		tw.Write(body)
		tw.Close()
		return buf.Bytes()
	}
	cases := map[string][]byte{
		"empty":    tarGz(t, map[string]string{"d/": ""}, false),
		"unsafe":   tarGz(t, map[string]string{"../evil": "x"}, false),
		"abs":      rawTar(&tar.Header{Name: "/etc/x", Typeflag: tar.TypeReg, Size: 1}, []byte("x")),
		"symlink":  rawTar(&tar.Header{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/etc"}, nil),
		"big":      rawTar(&tar.Header{Name: "big", Typeflag: tar.TypeReg, Size: maxVendorFileBytes + 1}, nil),
		"badgzip":  {0x1f, 0x8b, 0, 0},
		"truncate": rawTar(&tar.Header{Name: "f", Typeflag: tar.TypeReg, Size: 100}, []byte("x"))[:600],
	}
	for name, b := range cases {
		if err := extractTree(write(b), filepath.Join(dir, name)); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
	if err := extractTree(filepath.Join(dir, "missing"), dir); err == nil {
		t.Fatal("want open error")
	}
	// Duplicate file -> O_EXCL error.
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for range 2 {
		tw.WriteHeader(&tar.Header{Name: "f", Typeflag: tar.TypeReg, Size: 1})
		tw.Write([]byte("x"))
	}
	tw.Close()
	if err := extractTree(write(buf.Bytes()), filepath.Join(dir, "dup")); err == nil {
		t.Fatal("want duplicate error")
	}
	// switchLink errors.
	if err := switchLink(filepath.Join(dir, "nodir", "link"), "x"); err == nil {
		t.Fatal("want symlink error")
	}
	os.MkdirAll(filepath.Join(dir, "isdir", "sub"), 0o755)
	if err := switchLink(filepath.Join(dir, "isdir"), "x"); err == nil {
		t.Fatal("want rename error")
	}
}
