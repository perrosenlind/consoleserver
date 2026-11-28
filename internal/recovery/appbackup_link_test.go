package recovery

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestRestoreAppZIPNoWriteThroughLinks: app/ is csd-owned, so links planted there must never
// make the root recovery process write elsewhere.
func TestRestoreAppZIPNoWriteThroughLinks(t *testing.T) {
	t.Run("planted temp files", func(t *testing.T) {
		e := newTestEnv(t, false)
		e.putFile("var/lib/csd/app/backups/b.zip", appZip(t, false, nil))
		sentinel := filepath.Join(e.root, "sentinel")
		_ = os.WriteFile(sentinel, []byte("keep"), 0o600)
		dir := filepath.Join(e.root, "var/lib/csd/app/restore")
		_ = os.MkdirAll(dir, 0o750)
		_ = os.Symlink(sentinel, filepath.Join(dir, "pending.json.tmp"))
		_ = os.Symlink(sentinel, filepath.Join(dir, "pending.zip.tmp"))
		if _, err := e.srv.Restore(context.Background(), "app/b.zip"); err != nil {
			t.Fatal(err) // the planted links are removed, not followed
		}
		if b, _ := os.ReadFile(sentinel); string(b) != "keep" {
			t.Fatalf("sentinel overwritten: %q", b)
		}
	})
	t.Run("symlinked restore dir", func(t *testing.T) {
		e := newTestEnv(t, false)
		e.putFile("var/lib/csd/app/backups/b.zip", appZip(t, false, nil))
		elsewhere := filepath.Join(e.root, "elsewhere")
		_ = os.MkdirAll(elsewhere, 0o755)
		_ = os.Symlink(elsewhere, filepath.Join(e.root, "var/lib/csd/app/restore"))
		if _, err := e.srv.Restore(context.Background(), "app/b.zip"); err == nil {
			t.Fatal("symlinked restore dir accepted")
		}
		if names, _ := os.ReadDir(elsewhere); len(names) != 0 {
			t.Fatalf("wrote through the link: %v", names)
		}
	})
	t.Run("exclusive create", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "x")
		_ = os.Symlink(filepath.Join(dir, "target"), p)
		if err := writeExclusive(p, []byte("x")); err == nil {
			t.Fatal("followed a symlink")
		}
		if _, err := openNoFollow(p); err == nil {
			t.Fatal("opened a symlink")
		}
		if _, err := openNoFollow(dir); err == nil {
			t.Fatal("opened a directory")
		}
	})
}
