package files

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func newTestManager(t *testing.T, mut func(*Config)) (*Manager, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "files")
	cfg := Config{Root: dir, Now: func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) }}
	if mut != nil {
		mut(&cfg)
	}
	m, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m, dir
}

func code(err error) contracts.ErrorCode {
	var ce *contracts.Error
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

func TestCleanPath(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", ".", false},
		{".", ".", false},
		{"firmware", "firmware", false},
		{"firmware/a.bin", "firmware/a.bin", false},
		{"firmware//a.bin", "firmware/a.bin", false},
		{"firmware/./a.bin", "firmware/a.bin", false},
		{"firmware/", "firmware", false},
		{"/etc/passwd", "", true},
		{"C:/x", "", true},
		{"..", "", true},
		{"../x", "", true},
		{"firmware/../../x", "", true},
		{"firmware/../configs", "", true},
		{"a\\b", "", true},
		{"a\x00b", "", true},
		{string([]byte{0xff, 0xfe}), "", true},
		{strings.Repeat("a", MaxPathLen+1), "", true},
		{".csd-tmp/x", "", true},
		{".csd-trash", "", true},
		{"misc/.csd-tmp", "", true},
		{"misc/.csd-tmp-up-1", "", true},
		{"misc/a/.csd-trash/x", "", true},
		{"misc/.csd-tmpfoo", "", true},
		{"misc/csd-tmp", "misc/csd-tmp", false},
	}
	for _, tt := range tests {
		got, err := CleanPath(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("CleanPath(%q) err=%v wantErr=%v", tt.in, err, tt.wantErr)
			continue
		}
		if err != nil && code(err) != contracts.ErrInvalid {
			t.Errorf("CleanPath(%q) code=%s", tt.in, code(err))
		}
		if got != tt.want {
			t.Errorf("CleanPath(%q)=%q want %q", tt.in, got, tt.want)
		}
	}
}

func TestMapFSError(t *testing.T) {
	tests := []struct {
		err  error
		want contracts.ErrorCode
	}{
		{os.ErrNotExist, contracts.ErrNotFound},
		{os.ErrExist, contracts.ErrConflict},
		{os.ErrPermission, contracts.ErrForbidden},
		{errors.New("openat x: path escapes from parent"), contracts.ErrInvalid},
		{errors.New("x: not a directory"), contracts.ErrInvalid},
		{errors.New("x: directory not empty"), contracts.ErrConflict},
		{errors.New("x: is a directory"), contracts.ErrInvalid},
		{errors.New("boom"), contracts.ErrInternal},
		{contracts.Errf(contracts.ErrLocked, "x"), contracts.ErrLocked},
	}
	for _, tt := range tests {
		if got := code(mapFSError(tt.err)); got != tt.want {
			t.Errorf("mapFSError(%v)=%s want %s", tt.err, got, tt.want)
		}
	}
	if mapFSError(nil) != nil {
		t.Error("nil")
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(Config{}); code(err) != contracts.ErrInvalid {
		t.Fatalf("empty root: %v", err)
	}
	if _, err := New(Config{Root: t.TempDir(), Categories: []Category{{Name: "../x"}}}); err == nil {
		t.Fatal("bad category accepted")
	}
	if _, err := New(Config{Root: t.TempDir(), Categories: []Category{{Name: "a/b"}}}); err == nil {
		t.Fatal("nested category accepted")
	}
	// Root under a regular file cannot be created.
	f := filepath.Join(t.TempDir(), "file")
	os.WriteFile(f, nil, 0o600)
	if _, err := New(Config{Root: filepath.Join(f, "x")}); err == nil {
		t.Fatal("root under file accepted")
	}
}

func TestNewCreatesCategoriesAndCleansTemp(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "files")
	os.MkdirAll(filepath.Join(dir, "firmware", tmpDirName), 0o700)
	os.WriteFile(filepath.Join(dir, "firmware", tmpDirName, "stale"), []byte("x"), 0o600)
	m, err := New(Config{Root: dir, Trash: true})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	for _, c := range DefaultCategories {
		if fi, err := os.Stat(filepath.Join(dir, c.Name)); err != nil || !fi.IsDir() {
			t.Errorf("category %s missing", c.Name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "firmware", tmpDirName, "stale")); !os.IsNotExist(err) {
		t.Error("stale temp not removed")
	}
	for _, c := range DefaultCategories {
		if _, err := os.Stat(filepath.Join(dir, c.Name, trashDirName)); err != nil {
			t.Errorf("trash dir missing in %s", c.Name)
		}
		if _, err := os.Stat(filepath.Join(dir, c.Name, tmpDirName)); err != nil {
			t.Errorf("tmp dir missing in %s", c.Name)
		}
	}
	if got := len(m.Categories()); got != len(DefaultCategories) {
		t.Errorf("categories=%d", got)
	}
	c, ok := m.CategoryOf("firmware/x/y.bin")
	if !ok || !c.Protected {
		t.Errorf("CategoryOf firmware: %v %v", c, ok)
	}
	if c, _ := m.CategoryOf("pcap/a.pcap"); c.Protected {
		t.Error("pcap must not be protected")
	}
	if _, ok := m.CategoryOf("nope/x"); ok {
		t.Error("unknown category")
	}
}

func TestSymlinkEscapes(t *testing.T) {
	m, dir := newTestManager(t, nil)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "secret"), []byte("top secret"), 0o600)
	// Absolute symlink to outside dir and file.
	if err := os.Symlink(outside, filepath.Join(dir, "misc", "absdir")); err != nil {
		t.Skip("symlinks unsupported:", err)
	}
	os.Symlink(filepath.Join(outside, "secret"), filepath.Join(dir, "misc", "absfile"))
	// Relative symlink climbing out.
	os.Symlink("../../"+filepath.Base(outside), filepath.Join(dir, "misc", "reldir"))
	// Benign relative symlink inside root.
	os.WriteFile(filepath.Join(dir, "configs", "ok.cfg"), []byte("hostname a"), 0o600)
	os.Symlink("../configs/ok.cfg", filepath.Join(dir, "misc", "inside"))

	ctx := context.Background()
	for _, p := range []string{"misc/absdir/secret", "misc/absfile", "misc/reldir/secret"} {
		if _, _, err := m.Open(ctx, p); err == nil {
			t.Errorf("Open(%s) escaped root", p)
		}
		if _, err := m.ReadText(ctx, p); err == nil {
			t.Errorf("ReadText(%s) escaped root", p)
		}
		if _, err := m.Upload(ctx, p, strings.NewReader("x"), UploadOptions{Overwrite: true}); err == nil {
			t.Errorf("Upload(%s) escaped root", p)
		}
		if _, err := m.Checksum(ctx, p, nil); err == nil {
			t.Errorf("Checksum(%s) escaped root", p)
		}
	}
	if _, err := m.Upload(ctx, "misc/absdir/new", strings.NewReader("x"), UploadOptions{}); err == nil {
		t.Error("upload through escaping dir symlink")
	}
	if _, err := os.Stat(filepath.Join(outside, "new")); err == nil {
		t.Fatal("file written outside root")
	}
	if _, err := m.Mkdir(ctx, "misc/absdir/sub", false); err == nil {
		t.Error("mkdir through escaping symlink")
	}
	if _, err := m.List(ctx, "misc/absdir", "", 0); err == nil {
		t.Error("list through escaping symlink")
	}
	if s, err := m.ReadText(ctx, "misc/inside"); err != nil || s != "hostname a" {
		t.Errorf("inside symlink: %q %v", s, err)
	}
	// Listing misc shows links (escaping ones reported as links, not followed).
	page, err := m.List(ctx, "misc", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range page.Items {
		if !e.Symlink {
			t.Errorf("%s should be marked symlink", e.Path)
		}
	}
	st, err := m.Stat(ctx, "misc/inside")
	if err != nil || !st.Symlink || st.Size != int64(len("hostname a")) {
		t.Errorf("stat inside: %+v %v", st, err)
	}
	if _, err := m.Stat(ctx, "misc/absfile"); err == nil {
		t.Error("stat followed escaping link")
	}
	// Deleting the link itself is allowed and does not touch the target.
	if err := m.Delete(ctx, "misc/absfile", DeleteOptions{Permanent: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(outside, "secret")); err != nil {
		t.Fatal("target removed")
	}
}

type failingReader struct {
	n   int
	err error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, f.err
	}
	k := min(len(p), f.n)
	for i := range k {
		p[i] = 'a'
	}
	f.n -= k
	return k, nil
}

func tmpEmpty(t *testing.T, dir string) {
	t.Helper()
	for _, c := range DefaultCategories {
		ents, _ := os.ReadDir(filepath.Join(dir, c.Name, tmpDirName))
		if len(ents) != 0 {
			t.Errorf("temp dir of %s not empty: %d entries", c.Name, len(ents))
		}
	}
}

func TestUploadAtomicityAndLimits(t *testing.T) {
	m, dir := newTestManager(t, func(c *Config) { c.MaxUploadSize = 1000 })
	ctx := context.Background()
	res, err := m.Upload(ctx, "firmware/fw.bin", strings.NewReader("hello"), UploadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.SHA256 != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" || res.Size != 5 || !res.Protected {
		t.Fatalf("bad result %+v", res)
	}
	tmpEmpty(t, dir)

	cases := []struct {
		name string
		path string
		r    io.Reader
		opts UploadOptions
		want contracts.ErrorCode
	}{
		{"exists no overwrite", "firmware/fw.bin", strings.NewReader("x"), UploadOptions{}, contracts.ErrConflict},
		{"too large", "firmware/fw.bin", strings.NewReader(strings.Repeat("a", 1001)), UploadOptions{Overwrite: true}, contracts.ErrResourceLimit},
		{"read error mid-stream", "firmware/fw.bin", &failingReader{n: 500, err: errors.New("net reset")}, UploadOptions{Overwrite: true}, contracts.ErrInternal},
		{"checksum mismatch", "firmware/fw.bin", strings.NewReader("other"), UploadOptions{Overwrite: true, ExpectedSHA256: "00"}, contracts.ErrInvalid},
		{"root", ".", strings.NewReader("x"), UploadOptions{}, contracts.ErrInvalid},
		{"top level file", "x.bin", strings.NewReader("x"), UploadOptions{}, contracts.ErrInvalid},
		{"missing parent", "firmware/nodir/x.bin", strings.NewReader("x"), UploadOptions{}, contracts.ErrNotFound},
		{"parent is file", "firmware/fw.bin/x", strings.NewReader("x"), UploadOptions{}, contracts.ErrInvalid},
		{"onto directory", "firmware", strings.NewReader("x"), UploadOptions{Overwrite: true}, contracts.ErrInvalid},
		{"traversal", "../x", strings.NewReader("x"), UploadOptions{}, contracts.ErrInvalid},
	}
	for _, tc := range cases {
		_, err := m.Upload(ctx, tc.path, tc.r, tc.opts)
		if code(err) != tc.want {
			t.Errorf("%s: got %v want %s", tc.name, err, tc.want)
		}
		b, _ := os.ReadFile(filepath.Join(dir, "firmware", "fw.bin"))
		if string(b) != "hello" {
			t.Fatalf("%s: destination modified: %q", tc.name, b)
		}
		tmpEmpty(t, dir)
	}
	os.MkdirAll(filepath.Join(dir, "misc", "d"), 0o750)
	if _, err := m.Upload(ctx, "misc/d", strings.NewReader("x"), UploadOptions{Overwrite: true}); code(err) != contracts.ErrConflict {
		t.Errorf("onto dir: %v", err)
	}

	// Cancellation.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := m.Upload(cctx, "misc/c.bin", strings.NewReader("abc"), UploadOptions{}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancel: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "misc", "c.bin")); !os.IsNotExist(err) {
		t.Error("cancelled upload left a file")
	}

	// Overwrite with correct expected checksum succeeds; exact limit is OK.
	data := strings.Repeat("b", 1000)
	if _, err := m.Upload(ctx, "firmware/fw.bin", strings.NewReader(data), UploadOptions{Overwrite: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Upload(ctx, "firmware/fw2.bin", strings.NewReader("hello"), UploadOptions{
		ExpectedSHA256: "2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824"}); err != nil {
		t.Fatal(err)
	}
	tmpEmpty(t, dir)
}

func TestListPagination(t *testing.T) {
	m, _ := newTestManager(t, func(c *Config) { c.Trash = true })
	ctx := context.Background()
	for _, n := range []string{"c", "a", "b", "e", "d"} {
		if _, err := m.Upload(ctx, "misc/"+n+".txt", strings.NewReader(n), UploadOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	m.Mkdir(ctx, "misc/zdir", false)
	var got []string
	cursor := ""
	for range 10 {
		p, err := m.List(ctx, "misc", cursor, 2)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range p.Items {
			got = append(got, e.Name)
		}
		if p.NextCursor == "" {
			break
		}
		cursor = p.NextCursor
	}
	if strings.Join(got, ",") != "a.txt,b.txt,c.txt,d.txt,e.txt,zdir" {
		t.Errorf("pages: %v", got)
	}
	root, err := m.List(ctx, "", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range root.Items {
		if strings.HasPrefix(e.Name, ".csd") {
			t.Errorf("internal dir listed: %s", e.Name)
		}
		if !e.Dir || e.Category == "" {
			t.Errorf("root entry %+v", e)
		}
	}
	if len(root.Items) != len(DefaultCategories) {
		t.Errorf("root items %d", len(root.Items))
	}
	if _, err := m.List(ctx, "misc/a.txt", "", 0); code(err) != contracts.ErrInvalid {
		t.Errorf("list file: %v", err)
	}
	if _, err := m.List(ctx, "misc/none", "", 0); code(err) != contracts.ErrNotFound {
		t.Errorf("list missing: %v", err)
	}
	if _, err := m.List(ctx, "/abs", "", 0); code(err) != contracts.ErrInvalid {
		t.Errorf("list abs: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := m.List(cctx, "misc", "", 0); err == nil {
		t.Error("cancelled list")
	}
}

func TestListCap(t *testing.T) {
	m, _ := newTestManager(t, func(c *Config) { c.MaxListItems = 3 })
	ctx := context.Background()
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		m.Upload(ctx, "misc/"+n, strings.NewReader(n), UploadOptions{})
	}
	p, err := m.List(ctx, "misc", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	// The cap bounds raw directory entries (internal dirs included).
	if len(p.Items) == 0 || len(p.Items) > 3 {
		t.Errorf("cap not applied: %d", len(p.Items))
	}
}

func TestMkdir(t *testing.T) {
	m, _ := newTestManager(t, nil)
	ctx := context.Background()
	if _, err := m.Mkdir(ctx, "configs/a/b", false); code(err) != contracts.ErrNotFound {
		t.Errorf("no parents: %v", err)
	}
	e, err := m.Mkdir(ctx, "configs/a/b", true)
	if err != nil || !e.Dir || e.Category != "configs" || e.Size != 0 {
		t.Fatalf("%+v %v", e, err)
	}
	if _, err := m.Mkdir(ctx, "configs/a", false); code(err) != contracts.ErrConflict {
		t.Errorf("exists: %v", err)
	}
	if _, err := m.Mkdir(ctx, "newtop", true); code(err) != contracts.ErrInvalid {
		t.Errorf("top-level mkdir: %v", err)
	}
	if _, err := m.Mkdir(ctx, ".", true); code(err) != contracts.ErrInvalid {
		t.Errorf("root: %v", err)
	}
	if _, err := m.Mkdir(ctx, "../x", true); code(err) != contracts.ErrInvalid {
		t.Errorf("traversal: %v", err)
	}
}

func TestMove(t *testing.T) {
	m, dir := newTestManager(t, nil)
	ctx := context.Background()
	m.Upload(ctx, "configs/a.cfg", strings.NewReader("A"), UploadOptions{})
	m.Upload(ctx, "configs/b.cfg", strings.NewReader("B"), UploadOptions{})
	m.Mkdir(ctx, "configs/dir", false)
	m.Upload(ctx, "configs/dir/x", strings.NewReader("X"), UploadOptions{})

	cases := []struct {
		name, from, to string
		overwrite      bool
		want           contracts.ErrorCode
	}{
		{"conflict", "configs/a.cfg", "configs/b.cfg", false, contracts.ErrConflict},
		{"onto dir", "configs/a.cfg", "configs/dir", true, contracts.ErrConflict},
		{"category src", "configs", "misc/configs", false, contracts.ErrInvalid},
		{"category dst", "configs/a.cfg", "misc", false, contracts.ErrInvalid},
		{"root dst", "configs/a.cfg", ".", false, contracts.ErrInvalid},
		{"top-level dst", "configs/a.cfg", "newtop", false, contracts.ErrInvalid},
		{"into itself", "configs/dir", "configs/dir/sub", false, contracts.ErrInvalid},
		{"missing src", "configs/none", "configs/z", false, contracts.ErrNotFound},
		{"bad src", "../a", "configs/z", false, contracts.ErrInvalid},
		{"bad dst", "configs/a.cfg", "/abs", false, contracts.ErrInvalid},
		{"dst parent missing", "configs/a.cfg", "configs/nope/a", false, contracts.ErrNotFound},
	}
	for _, tc := range cases {
		if _, err := m.Move(ctx, tc.from, tc.to, tc.overwrite); code(err) != tc.want {
			t.Errorf("%s: %v want %s", tc.name, err, tc.want)
		}
	}
	if e, err := m.Move(ctx, "configs/a.cfg", "configs/a.cfg", false); err != nil || e.Path != "configs/a.cfg" {
		t.Errorf("same: %v", err)
	}
	if _, err := m.Move(ctx, "configs/a.cfg", "configs/b.cfg", true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "configs", "b.cfg")); string(b) != "A" {
		t.Errorf("overwrite content %q", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "configs", "a.cfg")); !os.IsNotExist(err) {
		t.Error("source still exists")
	}
	if e, err := m.Move(ctx, "configs/b.cfg", "firmware/b.cfg", false); err != nil || e.Category != "firmware" {
		t.Errorf("cross-category: %+v %v", e, err)
	}
	if _, err := m.Move(ctx, "configs/dir", "misc/dir", false); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "misc", "dir", "x")); string(b) != "X" {
		t.Error("dir move")
	}
}

func TestDeletePermanentAndTrash(t *testing.T) {
	m, dir := newTestManager(t, func(c *Config) { c.Trash = true })
	ctx := context.Background()
	m.Upload(ctx, "pcap/a.pcap", strings.NewReader("A"), UploadOptions{})
	m.Mkdir(ctx, "pcap/d", false)
	m.Upload(ctx, "pcap/d/x", strings.NewReader("X"), UploadOptions{})
	m.Mkdir(ctx, "pcap/empty", false)

	for _, tc := range []struct {
		p    string
		o    DeleteOptions
		want contracts.ErrorCode
	}{
		{".", DeleteOptions{}, contracts.ErrInvalid},
		{"pcap", DeleteOptions{Recursive: true}, contracts.ErrInvalid},
		{"pcap/none", DeleteOptions{}, contracts.ErrNotFound},
		{"pcap/d", DeleteOptions{}, contracts.ErrConflict},
		{"../etc", DeleteOptions{}, contracts.ErrInvalid},
	} {
		if err := m.Delete(ctx, tc.p, tc.o); code(err) != tc.want {
			t.Errorf("Delete(%s): %v want %s", tc.p, err, tc.want)
		}
	}
	if err := m.Delete(ctx, "pcap/empty", DeleteOptions{Permanent: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.Delete(ctx, "pcap/a.pcap", DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := m.Delete(ctx, "pcap/d", DeleteOptions{Recursive: true}); err != nil {
		t.Fatal(err)
	}
	items, err := m.ListTrash(ctx)
	if err != nil || len(items) != 2 {
		t.Fatalf("trash %v %v", items, err)
	}
	paths := map[string]string{}
	for _, it := range items {
		paths[it.Path] = it.ID
		if !it.DeletedAt.Equal(time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)) {
			t.Errorf("deleted at %v", it.DeletedAt)
		}
	}
	if _, err := m.Restore(ctx, paths["pcap/d"]); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "pcap", "d", "x")); string(b) != "X" {
		t.Error("restore dir content")
	}
	// Occupied restore target.
	m.Upload(ctx, "pcap/a.pcap", strings.NewReader("new"), UploadOptions{})
	if _, err := m.Restore(ctx, paths["pcap/a.pcap"]); code(err) != contracts.ErrConflict {
		t.Errorf("occupied: %v", err)
	}
	for _, bad := range []string{"", "..", "a/b", "nope"} {
		if _, err := m.Restore(ctx, bad); err == nil {
			t.Errorf("restore %q accepted", bad)
		}
	}
	if n, err := m.EmptyTrash(ctx, time.Hour); err != nil || n != 0 {
		t.Errorf("empty young: %d %v", n, err)
	}
	m.cfg.Now = func() time.Time { return time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC) }
	if n, err := m.EmptyTrash(ctx, time.Hour); err != nil || n != 1 {
		t.Errorf("empty old: %d %v", n, err)
	}
	if n, _ := m.EmptyTrash(ctx, 0); n != 0 {
		t.Errorf("trash should be empty: %d", n)
	}
}

func TestTrashDisabled(t *testing.T) {
	m, dir := newTestManager(t, nil)
	ctx := context.Background()
	m.Upload(ctx, "misc/a", strings.NewReader("A"), UploadOptions{})
	if err := m.Delete(ctx, "misc/a", DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "misc", "a")); !os.IsNotExist(err) {
		t.Error("not deleted")
	}
	items, err := m.ListTrash(ctx)
	if err != nil || len(items) != 0 {
		t.Errorf("%v %v", items, err)
	}
}

func TestChecksumsAndCache(t *testing.T) {
	m, dir := newTestManager(t, func(c *Config) { c.CacheEntries = 2 })
	ctx := context.Background()
	os.WriteFile(filepath.Join(dir, "firmware", "fw.bin"), []byte("abc"), 0o600)
	all, _ := ParseAlgos("sha256,md5,SHA-1")
	s, err := m.Checksum(ctx, "firmware/fw.bin", all)
	if err != nil {
		t.Fatal(err)
	}
	want := Checksums{
		SHA256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		MD5:    "900150983cd24fb0d6963f7d28e17f72",
		SHA1:   "a9993e364706816aba3e25717850c26c9cd0d89d",
	}
	if s != want {
		t.Fatalf("got %+v", s)
	}
	if m.cache.len() != 1 {
		t.Fatalf("cache len %d", m.cache.len())
	}
	// Cache hit: poison the cache to prove it is used for an unchanged file.
	fi, _ := os.Stat(filepath.Join(dir, "firmware", "fw.bin"))
	m.cache.put("firmware/fw.bin", fi.Size(), fi.ModTime().UTC(), Checksums{SHA256: "cached"})
	if s, _ := m.Checksum(ctx, "firmware/fw.bin", nil); s.SHA256 != "cached" {
		t.Errorf("cache not used: %+v", s)
	}
	if s, _ := m.Checksum(ctx, "firmware/fw.bin", []Algo{MD5}); s.MD5 != want.MD5 || s.SHA256 != "" {
		t.Errorf("pick: %+v", s)
	}
	// Changed size + mtime invalidates.
	os.WriteFile(filepath.Join(dir, "firmware", "fw.bin"), []byte("abcd"), 0o600)
	os.Chtimes(filepath.Join(dir, "firmware", "fw.bin"), time.Now(), time.Now().Add(time.Hour))
	if s, _ := m.Checksum(ctx, "firmware/fw.bin", nil); s.SHA256 != "88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589" {
		t.Errorf("stale: %+v", s)
	}
	// LRU bound.
	for _, n := range []string{"a", "b", "c"} {
		os.WriteFile(filepath.Join(dir, "misc", n), []byte(n), 0o600)
		m.Checksum(ctx, "misc/"+n, nil)
	}
	if m.cache.len() != 2 {
		t.Errorf("cache not bounded: %d", m.cache.len())
	}
	// Errors.
	if _, err := m.Checksum(ctx, "firmware", nil); code(err) != contracts.ErrInvalid {
		t.Errorf("dir: %v", err)
	}
	if _, err := m.Checksum(ctx, "firmware/none", nil); code(err) != contracts.ErrNotFound {
		t.Errorf("missing: %v", err)
	}
	if _, err := m.Checksum(ctx, "misc/a", []Algo{"crc32"}); code(err) != contracts.ErrInvalid {
		t.Errorf("bad algo: %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	os.WriteFile(filepath.Join(dir, "misc", "z"), []byte("z"), 0o600)
	if _, err := m.Checksum(cctx, "misc/z", nil); !errors.Is(err, context.Canceled) {
		t.Errorf("cancel: %v", err)
	}
	// Upload primes the cache.
	res, _ := m.Upload(ctx, "misc/up", strings.NewReader("abc"), UploadOptions{})
	if _, ok := m.cache.get("misc/up", res.Size, res.ModTime); !ok {
		t.Error("upload did not prime cache")
	}
}

func TestParseAlgos(t *testing.T) {
	tests := []struct {
		in   string
		want []Algo
		err  bool
	}{
		{"", []Algo{SHA256}, false},
		{"md5", []Algo{MD5}, false},
		{"sha256, sha256 ,md5", []Algo{SHA256, MD5}, false},
		{"SHA-256,sha-1", []Algo{SHA256, SHA1}, false},
		{"crc", nil, true},
	}
	for _, tt := range tests {
		got, err := ParseAlgos(tt.in)
		if (err != nil) != tt.err || strings.Join(algoStrs(got), ",") != strings.Join(algoStrs(tt.want), ",") {
			t.Errorf("ParseAlgos(%q)=%v,%v", tt.in, got, err)
		}
	}
}

func algoStrs(a []Algo) []string {
	var s []string
	for _, x := range a {
		s = append(s, string(x))
	}
	return s
}

func TestChecksumsHelpers(t *testing.T) {
	c := Checksums{SHA256: "a"}
	if !c.has(SHA256) || c.has(MD5) || c.has(SHA1) || c.has("x") {
		t.Error("has")
	}
	c = c.merge(Checksums{MD5: "m", SHA1: "s"})
	if c != (Checksums{SHA256: "a", MD5: "m", SHA1: "s"}) {
		t.Errorf("merge %+v", c)
	}
	if p := pick(c, []Algo{SHA1}); p != (Checksums{SHA1: "s"}) {
		t.Errorf("pick %+v", p)
	}
	cc := newChecksumCache(1)
	now := time.Now()
	cc.put("p", 1, now, Checksums{SHA256: "a"})
	cc.put("p", 1, now, Checksums{MD5: "b"})
	if got, ok := cc.get("p", 1, now); !ok || got.SHA256 != "a" || got.MD5 != "b" {
		t.Errorf("merge put %+v", got)
	}
	if _, ok := cc.get("p", 2, now); ok {
		t.Error("size must be part of key")
	}
}

// blockingReader lets a test observe the filesystem mid-upload.
type blockingReader struct {
	first   []byte
	started chan struct{}
	release chan struct{}
	sent    bool
}

func (b *blockingReader) Read(p []byte) (int, error) {
	if !b.sent {
		b.sent = true
		n := copy(p, b.first)
		close(b.started)
		return n, nil
	}
	<-b.release
	return 0, io.EOF
}

func TestUploadTempLivesInCategory(t *testing.T) {
	m, dir := newTestManager(t, nil)
	br := &blockingReader{first: []byte("partial"), started: make(chan struct{}), release: make(chan struct{})}
	done := make(chan error, 1)
	go func() {
		_, err := m.Upload(context.Background(), "pcap/cap.pcap", br, UploadOptions{})
		done <- err
	}()
	<-br.started
	time.Sleep(20 * time.Millisecond)
	ents, _ := os.ReadDir(filepath.Join(dir, "pcap", tmpDirName))
	if len(ents) != 1 {
		t.Errorf("temp file not staged inside the category: %d", len(ents))
	}
	if _, err := os.Stat(filepath.Join(dir, "pcap", "cap.pcap")); !os.IsNotExist(err) {
		t.Error("partial file visible at destination")
	}
	// Hidden from listings while in flight.
	p, _ := m.List(context.Background(), "pcap", "", 0)
	if len(p.Items) != 0 {
		t.Errorf("temp listed: %+v", p.Items)
	}
	close(br.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	tmpEmpty(t, dir)
}

func TestLinkUnsupportedFallback(t *testing.T) {
	for _, e := range []error{syscall.EPERM, syscall.ENOTSUP, syscall.EXDEV, syscall.EMLINK, syscall.ENOSYS} {
		if !linkUnsupported(&os.LinkError{Op: "link", Err: e}) {
			t.Errorf("%v not treated as unsupported", e)
		}
	}
	if linkUnsupported(&os.LinkError{Op: "link", Err: syscall.EEXIST}) {
		t.Error("EEXIST is not 'unsupported'")
	}
	m, dir := newTestManager(t, nil)
	m.link = func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.EPERM} } // e.g. exFAT
	ctx := context.Background()
	if _, err := m.Upload(ctx, "firmware/a.bin", strings.NewReader("A"), UploadOptions{}); err != nil {
		t.Fatalf("upload without hard links: %v", err)
	}
	if _, err := m.Upload(ctx, "firmware/a.bin", strings.NewReader("B"), UploadOptions{}); code(err) != contracts.ErrConflict {
		t.Errorf("no-clobber without links: %v", err)
	}
	m.Upload(ctx, "firmware/b.bin", strings.NewReader("B"), UploadOptions{})
	if _, err := m.Move(ctx, "firmware/b.bin", "firmware/c.bin", false); err != nil {
		t.Fatalf("move without links: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "firmware", "a.bin")); string(b) != "A" {
		t.Errorf("content %q", b)
	}
	tmpEmpty(t, dir)
	// Other link errors propagate.
	m.link = func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.EIO} }
	if _, err := m.Upload(ctx, "firmware/d.bin", strings.NewReader("D"), UploadOptions{}); err == nil {
		t.Error("EIO swallowed")
	}
	tmpEmpty(t, dir)
}

func TestMoveAcrossDevices(t *testing.T) {
	m, dir := newTestManager(t, nil)
	ctx := context.Background()
	real := m.rename
	m.rename = func(o, n string) error {
		if topLevel(o) != topLevel(n) {
			return &os.LinkError{Op: "rename", Old: o, New: n, Err: syscall.EXDEV}
		}
		return real(o, n)
	}
	m.link = func(o, n string) error {
		if topLevel(o) != topLevel(n) {
			return &os.LinkError{Op: "link", Old: o, New: n, Err: syscall.EXDEV}
		}
		return m.root.Link(o, n)
	}
	m.Upload(ctx, "pcap/a.pcap", strings.NewReader("capture"), UploadOptions{})
	e, err := m.Move(ctx, "pcap/a.pcap", "exports/a.pcap", false)
	if err != nil || e.Category != "exports" {
		t.Fatalf("cross-device move: %+v %v", e, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "exports", "a.pcap")); string(b) != "capture" {
		t.Errorf("content %q", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "pcap", "a.pcap")); !os.IsNotExist(err) {
		t.Error("source not removed")
	}
	// Overwrite across devices.
	m.Upload(ctx, "pcap/b.pcap", strings.NewReader("new"), UploadOptions{})
	if _, err := m.Move(ctx, "pcap/b.pcap", "exports/a.pcap", true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "exports", "a.pcap")); string(b) != "new" {
		t.Errorf("overwrite content %q", b)
	}
	m.Mkdir(ctx, "pcap/d", false)
	if _, err := m.Move(ctx, "pcap/d", "exports/d", false); code(err) != contracts.ErrInvalid {
		t.Errorf("cross-device dir move: %v", err)
	}
	tmpEmpty(t, dir)
}

func TestCopyMoveErrors(t *testing.T) {
	m, _ := newTestManager(t, nil)
	ctx := context.Background()
	if _, err := m.copyMove(ctx, "pcap/none", "exports/x", false); code(err) != contracts.ErrNotFound {
		t.Errorf("missing src: %v", err)
	}
	m.Upload(ctx, "pcap/a", strings.NewReader("a"), UploadOptions{})
	m.Upload(ctx, "exports/a", strings.NewReader("b"), UploadOptions{})
	if _, err := m.copyMove(ctx, "pcap/a", "exports/a", false); code(err) != contracts.ErrConflict {
		t.Errorf("conflict: %v", err)
	}
}

func TestTrashUncategorised(t *testing.T) {
	m, dir := newTestManager(t, func(c *Config) { c.Trash = true })
	os.MkdirAll(filepath.Join(dir, "legacy"), 0o750)
	os.WriteFile(filepath.Join(dir, "legacy", "x"), []byte("x"), 0o600)
	ctx := context.Background()
	if err := m.Delete(ctx, "legacy/x", DeleteOptions{}); code(err) != contracts.ErrInvalid {
		t.Errorf("trash outside category: %v", err)
	}
	if err := m.Delete(ctx, "legacy/x", DeleteOptions{Permanent: true}); err != nil {
		t.Error(err)
	}
	// Upload into an externally created top-level dir stages next to the target.
	if _, err := m.Upload(ctx, "legacy/y", strings.NewReader("y"), UploadOptions{}); err != nil {
		t.Fatal(err)
	}
	ents, _ := os.ReadDir(filepath.Join(dir, "legacy"))
	if len(ents) != 1 {
		t.Errorf("leftovers in legacy: %d", len(ents))
	}
}
