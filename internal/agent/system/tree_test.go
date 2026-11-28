package system

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOSTree(t *testing.T) {
	root := t.TempDir()
	tr := OSTree{Root: root}
	if err := tr.MkdirAll("/a/b", 0o755); err != nil {
		t.Fatal(err)
	}
	w, err := tr.Create("/a/b/f", 0o640)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, "hello")
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Create("/a/b/f", 0o640); err == nil {
		t.Fatal("create must be exclusive")
	}
	fi, err := tr.Lstat("/a/b/f")
	if err != nil || fi.Size != 5 || fi.Mode.Perm() != 0o640 || fi.IsDir {
		t.Fatalf("%+v %v", fi, err)
	}
	if err := os.Symlink("f", filepath.Join(root, "a/b/l")); err != nil {
		t.Fatal(err)
	}
	if fi, _ := tr.Lstat("/a/b/l"); fi.Mode&os.ModeSymlink == 0 {
		t.Fatal("lstat follows symlink")
	}
	if _, err := tr.Lstat("/nope"); err == nil {
		t.Fatal("lstat missing")
	}
	names, err := tr.ReadDir("/a/b")
	if err != nil || strings.Join(names, ",") != "f,l" {
		t.Fatal(names, err)
	}
	if _, err := tr.ReadDir("/nope"); err == nil {
		t.Fatal("readdir missing")
	}
	r, err := tr.Open("/a/b/f")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(r)
	r.Close()
	if string(b) != "hello" {
		t.Fatal(string(b))
	}
	if err := tr.Rename("/a/b", "/a/c"); err != nil {
		t.Fatal(err)
	}
	if err := tr.AppendFile("/x/h.jsonl", []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := tr.AppendFile("/x/h.jsonl", []byte("2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "x/h.jsonl")); string(b) != "1\n2\n" {
		t.Fatal(string(b))
	}
	if err := tr.AppendFile("/a/c/f/sub", []byte("x"), 0o644); err == nil {
		t.Fatal("append below a file")
	}
	if err := tr.RemoveAll("/a"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "a")); !os.IsNotExist(err) {
		t.Fatal("removeall")
	}
	if err := (OSTree{}).RemoveAll("/"); err == nil {
		t.Fatal("must refuse /")
	}
	if (OSTree{}).p("/x") != "/x" {
		t.Fatal("no root")
	}
	if _, err := tr.Create("/missing/dir/f", 0o644); err == nil {
		t.Fatal("create in missing dir")
	}
}

func TestLockHeldMissingFile(t *testing.T) {
	held, err := lockHeld(filepath.Join(t.TempDir(), "nope"))
	if err != nil || held {
		t.Fatal(held, err)
	}
	p := filepath.Join(t.TempDir(), "lock")
	_ = os.WriteFile(p, nil, 0o644)
	if held, err := lockHeld(p); err != nil || held {
		t.Fatal(held, err)
	}
}
