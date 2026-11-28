package plugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKVStore(t *testing.T) {
	p := filepath.Join(t.TempDir(), "kv.json")
	s, err := openKV(p, 20)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("a", []byte("12345")); err != nil { // 6 bytes
		t.Fatal(err)
	}
	if err := s.Set("a", []byte("1234567890")); err != nil { // replace: 11 bytes
		t.Fatal(err)
	}
	if err := s.Set("b", []byte("1234567890")); err == nil { // would be 22
		t.Fatal("quota not enforced")
	}
	if err := s.Set("", nil); err == nil {
		t.Fatal("empty key")
	}
	if err := s.Set(strings.Repeat("k", MaxKVKey+1), nil); err == nil {
		t.Fatal("long key")
	}
	if err := s.Delete(""); err == nil {
		t.Fatal("empty key delete")
	}
	if err := s.Delete("missing"); err != nil {
		t.Fatal(err)
	}
	// persisted
	s2, err := openKV(p, 20)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := s2.Get("a"); !ok || string(v) != "1234567890" || s2.used != 11 {
		t.Fatalf("%q %v %d", v, ok, s2.used)
	}
	if err := s2.Delete("a"); err != nil {
		t.Fatal(err)
	}
	if s2.used != 0 {
		t.Fatal(s2.used)
	}
	s3, _ := openKV(p, 20)
	if _, ok := s3.Get("a"); ok {
		t.Fatal("delete not persisted")
	}
}

func TestKVOpenErrors(t *testing.T) {
	d := t.TempDir()
	bad := filepath.Join(d, "bad.json")
	os.WriteFile(bad, []byte("{"), 0o600)
	if _, err := openKV(bad, 10); err == nil {
		t.Fatal("corrupt accepted")
	}
	null := filepath.Join(d, "null.json")
	os.WriteFile(null, []byte("null"), 0o600)
	if s, err := openKV(null, 10); err != nil || s.data == nil {
		t.Fatal(err)
	}
	if _, err := openKV(d, 10); err == nil { // a directory
		t.Fatal("dir accepted")
	}
}

func TestKVPersistFailureRollsBack(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "sub", "kv.json")
	s, _ := openKV(p, 100)
	if err := s.Set("a", []byte("1")); err != nil {
		t.Fatal(err)
	}
	// Make the directory unwritable so persist fails.
	os.Chmod(filepath.Dir(p), 0o500)
	defer os.Chmod(filepath.Dir(p), 0o750)
	if os.Getuid() == 0 {
		t.Skip("root ignores permissions")
	}
	if err := s.Set("b", []byte("2")); err == nil {
		t.Fatal("expected persist failure")
	}
	if _, ok := s.Get("b"); ok {
		t.Fatal("not rolled back")
	}
	if err := s.Set("a", []byte("3")); err == nil {
		t.Fatal("expected persist failure")
	}
	if v, _ := s.Get("a"); string(v) != "1" {
		t.Fatal("replace not rolled back")
	}
	if err := s.Delete("a"); err == nil {
		t.Fatal("expected persist failure")
	}
	if _, ok := s.Get("a"); !ok {
		t.Fatal("delete not rolled back")
	}
}

func TestWriteFileAtomic(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "x", "f")
	if err := writeFileAtomic(p, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode())
	}
	f := filepath.Join(d, "file")
	os.WriteFile(f, nil, 0o644)
	if err := writeFileAtomic(filepath.Join(f, "y"), nil, 0o600); err == nil {
		t.Fatal("expected error")
	}
}
