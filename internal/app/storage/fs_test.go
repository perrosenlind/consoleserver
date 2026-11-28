package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUsage(t *testing.T) {
	tests := []struct {
		u    Usage
		used uint64
		pct  float64
	}{
		{Usage{}, 0, 0},
		{Usage{Total: 100, Free: 50, Avail: 40}, 60, 60},
		{Usage{Total: 100, Avail: 100}, 0, 0},
		{Usage{Total: 100, Avail: 200}, 0, 0},
		{Usage{Total: 200, Avail: 0}, 200, 100},
	}
	for _, tc := range tests {
		if got := tc.u.Used(); got != tc.used {
			t.Errorf("%+v Used=%d want %d", tc.u, got, tc.used)
		}
		if got := tc.u.UsedPercent(); got != tc.pct {
			t.Errorf("%+v UsedPercent=%v want %v", tc.u, got, tc.pct)
		}
	}
}

func writeFile(t *testing.T, p string, size int, mtime time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func TestOSFSList(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.log"), 10, t0)
	writeFile(t, filepath.Join(dir, "sub", "b.log"), 20, t0.Add(time.Hour))
	writeFile(t, filepath.Join(dir, "sub", "deeper", "c.log"), 30, t0)
	outside := filepath.Join(t.TempDir(), "secret")
	writeFile(t, outside, 99, t0)
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Dir(outside), filepath.Join(dir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	fs := OSFS{}
	files, trunc, err := fs.List(context.Background(), dir, 0)
	if err != nil || trunc {
		t.Fatalf("err=%v trunc=%v", err, trunc)
	}
	if len(files) != 3 {
		t.Fatalf("want 3 regular files (symlinks skipped), got %+v", files)
	}
	if files[0].Path != filepath.Join(dir, "a.log") || files[0].Size != 10 || !files[0].ModTime.Equal(t0) {
		t.Errorf("bad first entry %+v", files[0])
	}
	if files[0].ModTime.Location() != time.UTC {
		t.Error("mtime not UTC")
	}

	files, trunc, err = fs.List(context.Background(), dir, 2)
	if err != nil || !trunc || len(files) != 2 {
		t.Fatalf("limit: err=%v trunc=%v n=%d", err, trunc, len(files))
	}

	files, trunc, err = fs.List(context.Background(), filepath.Join(dir, "missing"), 0)
	if err != nil || trunc || len(files) != 0 {
		t.Fatalf("missing root: %v %v %v", files, trunc, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := fs.List(ctx, dir, 0); !errors.Is(err, context.Canceled) {
		t.Fatalf("want canceled, got %v", err)
	}
}

func TestOSFSListUnreadableSubdir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores permissions")
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "ok.log"), 1, t0)
	locked := filepath.Join(dir, "locked")
	writeFile(t, filepath.Join(locked, "x.log"), 1, t0)
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	files, _, err := OSFS{}.List(context.Background(), dir, 0)
	if err != nil {
		t.Fatalf("unreadable subdir should be skipped: %v", err)
	}
	if len(files) != 1 {
		t.Fatalf("got %+v", files)
	}
}

func TestOSFSListRootIsFileOrUnreadable(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "single")
	writeFile(t, p, 5, t0)
	files, _, err := OSFS{}.List(context.Background(), p, 0)
	if err != nil || len(files) != 1 {
		t.Fatalf("root file: %v %v", files, err)
	}
	if os.Geteuid() == 0 {
		return
	}
	locked := filepath.Join(dir, "lockedroot")
	if err := os.Mkdir(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	if _, _, err := (OSFS{}).List(context.Background(), locked, 0); err == nil {
		t.Fatal("unreadable root must error")
	}
}

func TestOSFSRemoveAndUsage(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x")
	writeFile(t, p, 1, t0)
	fs := OSFS{}
	if err := fs.Remove(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("not removed")
	}
	if err := fs.Remove(p); err == nil {
		t.Fatal("removing missing file must fail")
	}
	u, err := fs.Usage(dir)
	if err != nil {
		t.Fatal(err)
	}
	if u.Total == 0 || u.Avail > u.Total {
		t.Fatalf("implausible usage %+v", u)
	}
	if _, err := fs.Usage(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("usage of missing path must fail")
	}
}
