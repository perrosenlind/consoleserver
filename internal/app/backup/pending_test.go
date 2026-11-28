package backup

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func stagePending(t *testing.T, dir string, arc []byte, meta string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, PendingArchiveName), arc, 0o600); err != nil {
		t.Fatal(err)
	}
	if meta != "" {
		if err := os.WriteFile(filepath.Join(dir, PendingMetaName), []byte(meta), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func names(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

func fixedNow(ts ...time.Time) func() time.Time {
	i := 0
	return func() time.Time {
		t := ts[min(i, len(ts)-1)]
		i++
		return t
	}
}

func TestApplyPendingApplied(t *testing.T) {
	src := newEnv(t, nil, sample)
	arc, _ := src.export(t, ExportOptions{})
	dst := newEnv(t, nil, map[string]map[string]string{"macros": {"old": "gone"}})
	dir := t.TempDir()
	stagePending(t, dir, arc, `{"source":"usb/backup.zip","staged_at":"2026-01-02T03:00:00Z","sections":["adapters"],"secrets_skipped":true,"mode":"replace"}`)
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	res, err := dst.svc.ApplyPending(ctx, PendingOptions{Dir: dir, Now: fixedNow(now), PolicySections: []string{"macros", "nope"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != RestoreApplied || res.Source != "usb/backup.zip" || !res.SecretsSkipped || res.StagedAt == nil ||
		res.Mode != ModeReplace || !res.PolicyRestored || len(res.Sections) != 3 || res.Archive != "applied-20260102T030405Z.zip" || res.Manifest == nil {
		t.Fatalf("result %+v", res)
	}
	// Replace mode: the old macro is gone.
	if _, ok := dst.secs["macros"].items["old"]; ok || dst.secs["macros"].items["m1"] != "show version" {
		t.Fatalf("macros %v", dst.secs["macros"].items)
	}
	if got := strings.Join(names(t, dir), ","); got != "applied-20260102T030405Z.json,applied-20260102T030405Z.zip,last-restore.json" {
		t.Fatal(got)
	}
	last, err := LastRestore(dir)
	if err != nil || last.Status != RestoreApplied || last.Archive != res.Archive {
		t.Fatal(last, err)
	}
	// Nothing pending: no-op.
	if r, err := dst.svc.ApplyPending(ctx, PendingOptions{Dir: dir}); r != nil || err != nil {
		t.Fatal(r, err)
	}
	if _, err := dst.svc.ApplyPending(ctx, PendingOptions{}); err == nil {
		t.Fatal("dir required")
	}
}

func TestApplyPendingSkipsSecretsAndUnknown(t *testing.T) {
	vault := &fakeVault{}
	src := newEnv(t, vault, sample)
	arc, _ := src.export(t, ExportOptions{IncludeSecrets: true, Passphrase: []byte("correct horse battery")})
	dst := newEnv(t, &fakeVault{}, nil)
	dir := t.TempDir()
	stagePending(t, dir, arc, "")
	res, err := dst.svc.ApplyPending(ctx, PendingOptions{Dir: dir})
	if err != nil || res.Status != RestoreApplied || res.PolicyRestored {
		t.Fatal(res, err)
	}
	if dst.secs["devices"].items["d1"] != "FGT-LAB-A" {
		t.Fatal("not imported")
	}
}

func TestApplyPendingFailures(t *testing.T) {
	src := newEnv(t, nil, sample)
	arc, _ := src.export(t, ExportOptions{})
	cases := map[string]struct {
		stage func(t *testing.T, dir string)
		env   func(e *env)
		want  string
	}{
		"corrupt": {stage: func(t *testing.T, dir string) { stagePending(t, dir, []byte("not a zip"), "") }, want: "zip"},
		"mode": {stage: func(t *testing.T, dir string) { stagePending(t, dir, arc, `{"mode":"merge"}`) },
			want: "replace only"},
		"symlink": {stage: func(t *testing.T, dir string) {
			target := filepath.Join(t.TempDir(), "real.zip")
			_ = os.WriteFile(target, arc, 0o600)
			_ = os.Symlink(target, filepath.Join(dir, PendingArchiveName))
		}, want: "not a regular file"},
		"import": {stage: func(t *testing.T, dir string) { stagePending(t, dir, arc, "{bad json") },
			env: func(e *env) { e.secs["devices"].failImport = errors.New("disk full") }, want: "disk full"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dst := newEnv(t, nil, nil)
			if c.env != nil {
				c.env(dst)
			}
			dir := t.TempDir()
			c.stage(t, dir)
			res, err := dst.svc.ApplyPending(ctx, PendingOptions{Dir: dir, Now: fixedNow(time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC))})
			if err == nil || res == nil || res.Status != RestoreFailed || !strings.Contains(res.Error, c.want) {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			got := names(t, dir)
			if strings.Join(got, ",") != "failed-20260304T050607Z.json,failed-20260304T050607Z.zip,last-restore.json" {
				t.Fatal(got)
			}
			last, _ := LastRestore(dir)
			if last == nil || last.Status != RestoreFailed || last.Error != res.Error {
				t.Fatal(last)
			}
		})
	}
}

// blockSection's Import blocks until release is closed, ignoring ctx.
type blockSection struct {
	*fakeSection
	release chan struct{}
}

func (b blockSection) Import(context.Context, json.RawMessage, Mode) error {
	<-b.release
	return nil
}

func TestApplyPendingTimeoutIsBounded(t *testing.T) {
	src := newEnv(t, nil, sample)
	arc, _ := src.export(t, ExportOptions{Sections: []string{"macros"}})
	reg := NewRegistry()
	bs := blockSection{fakeSection: &fakeSection{name: "macros", items: map[string]string{}}, release: make(chan struct{})}
	defer close(bs.release)
	if err := reg.Register(bs); err != nil {
		t.Fatal(err)
	}
	svc, _ := New(Config{Registry: reg, Transactor: &fakeTransactor{}})
	dir := t.TempDir()
	stagePending(t, dir, arc, "")
	start := time.Now()
	res, err := svc.ApplyPending(ctx, PendingOptions{Dir: dir, Timeout: 50 * time.Millisecond})
	if err == nil || res.Status != RestoreFailed || !strings.Contains(res.Error, "did not finish") || time.Since(start) > 5*time.Second {
		t.Fatal(res, err)
	}
}

func TestApplyPendingStaleImporting(t *testing.T) {
	src := newEnv(t, nil, sample)
	arc, _ := src.export(t, ExportOptions{})
	dst := newEnv(t, nil, nil)
	dir := t.TempDir()
	// csd-app died during an earlier import: recorded as failed, not retried.
	_ = os.WriteFile(filepath.Join(dir, "importing-20260101T000000Z.zip"), arc, 0o600)
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	res, err := dst.svc.ApplyPending(ctx, PendingOptions{Dir: dir, Now: fixedNow(now)})
	if err == nil || res.Status != RestoreFailed || !strings.Contains(res.Error, "not retried") {
		t.Fatal(res, err)
	}
	if len(dst.secs["adapters"].items) != 0 {
		t.Fatal("stale archive was imported")
	}
	// A stale file and a new pending archive: the pending one is applied afterwards.
	_ = os.WriteFile(filepath.Join(dir, "importing-20260101T000001Z.zip"), arc, 0o600)
	stagePending(t, dir, arc, "")
	res, err = dst.svc.ApplyPending(ctx, PendingOptions{Dir: dir, Now: fixedNow(now)})
	if err != nil || res.Status != RestoreApplied {
		t.Fatal(res, err)
	}
	for _, n := range names(t, dir) {
		if strings.HasPrefix(n, "importing-") || strings.HasPrefix(n, "pending") {
			t.Fatalf("left behind: %v", names(t, dir))
		}
	}
}

func TestPruneRestoredAndHelpers(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"applied-20260101T000000Z", "failed-20260102T000000Z", "applied-20260103T000000Z", "applied-20260104T000000Z"} {
		_ = os.WriteFile(filepath.Join(dir, n+".zip"), nil, 0o600)
		_ = os.WriteFile(filepath.Join(dir, n+".json"), nil, 0o600)
	}
	pruneRestored(dir, 2)
	if got := strings.Join(names(t, dir), ","); got != "applied-20260103T000000Z.json,applied-20260103T000000Z.zip,applied-20260104T000000Z.json,applied-20260104T000000Z.zip" {
		t.Fatal(got)
	}
	if p := uniquePath(dir, "applied-20260104T000000Z", ".zip"); filepath.Base(p) != "applied-20260104T000000Z-1.zip" {
		t.Fatal(p)
	}
	// LastRestore: none, malformed, symlink.
	if r, err := LastRestore(t.TempDir()); r != nil || err != nil {
		t.Fatal(r, err)
	}
	_ = os.WriteFile(filepath.Join(dir, LastRestoreName), []byte("{"), 0o600)
	if _, err := LastRestore(dir); err == nil {
		t.Fatal("malformed accepted")
	}
	link := t.TempDir()
	_ = os.Symlink(filepath.Join(dir, LastRestoreName), filepath.Join(link, LastRestoreName))
	if _, err := LastRestore(link); err == nil {
		t.Fatal("symlink followed")
	}
	if readPendingMeta(filepath.Join(dir, "missing")) != nil || readPendingMeta(dir) != nil {
		t.Fatal("meta")
	}
	if err := writeFileAtomic(filepath.Join(dir, "no", "such"), nil); err == nil {
		t.Fatal("want error")
	}
}
