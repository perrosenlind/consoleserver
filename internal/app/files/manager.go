// Package files implements the sandboxed file manager (§57, §58) rooted at
// /var/lib/csd/files (docs/02-interfaces.md §1).
//
// All filesystem access goes through an *os.Root, so symlinks that point
// outside the root are refused by the kernel-level openat walk, and
// CleanPath additionally rejects absolute paths and ".." lexically.
// Uploads are streamed into a private temp directory on the same
// filesystem and then atomically renamed (or hard-linked when overwrite is
// not allowed) into place, so readers never observe partial files.
package files

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Category is a top-level directory of the files root.
type Category struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Protected categories hold user content (firmware, uploads); retention
	// must never purge them.
	Protected bool `json:"protected"`
}

// DefaultCategories are the top-level directories created under the root.
var DefaultCategories = []Category{
	{Name: "firmware", Description: "Firmware images", Protected: true},
	{Name: "configs", Description: "Device configurations", Protected: true},
	{Name: "pcap", Description: "Packet captures", Protected: false},
	{Name: "exports", Description: "Exported logs and reports", Protected: false},
	{Name: "scripts", Description: "Scripts", Protected: true},
	{Name: "bundles", Description: "Diagnostic bundles", Protected: false},
	{Name: "misc", Description: "Miscellaneous user uploads", Protected: true},
}

// Config configures a Manager.
type Config struct {
	Root          string     // directory; created if missing
	Categories    []Category // default DefaultCategories
	MaxUploadSize int64      // bytes; default 4 GiB
	MaxTextSize   int64      // bytes; default 5 MiB
	Trash         bool       // Delete moves to trash unless Permanent
	CacheEntries  int        // checksum cache size; default 1024
	MaxListItems  int        // hard cap for a single directory read; default 10000
	Now           func() time.Time
}

// Manager is the file manager service.
type Manager struct {
	cfg     Config
	root    *os.Root
	cats    map[string]Category
	cache   *checksumCache
	writeMu sync.Mutex // serializes text writes (etag check + replace)

	// Filesystem primitives; replaceable in tests to simulate FAT/CIFS
	// (no hard links) and cross-device categories.
	link   func(oldname, newname string) error
	rename func(oldname, newname string) error
}

// Entry describes a file or directory.
type Entry struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	Dir       bool      `json:"dir"`
	Symlink   bool      `json:"symlink,omitempty"`
	Size      int64     `json:"size"`
	ModTime   time.Time `json:"mod_time"`
	Mode      string    `json:"mode"`
	Category  string    `json:"category,omitempty"`
	Protected bool      `json:"protected"`
	Language  string    `json:"language,omitempty"`
}

// New opens (and initializes) the files root.
func New(cfg Config) (*Manager, error) {
	if cfg.Root == "" {
		return nil, contracts.Errf(contracts.ErrInvalid, "files root not configured")
	}
	if cfg.Categories == nil {
		cfg.Categories = DefaultCategories
	}
	if cfg.MaxUploadSize <= 0 {
		cfg.MaxUploadSize = 4 << 30
	}
	if cfg.MaxTextSize <= 0 {
		cfg.MaxTextSize = 5 << 20
	}
	if cfg.CacheEntries <= 0 {
		cfg.CacheEntries = 1024
	}
	if cfg.MaxListItems <= 0 {
		cfg.MaxListItems = 10000
	}
	if cfg.Now == nil {
		cfg.Now = contracts.Now
	}
	if err := os.MkdirAll(cfg.Root, 0o750); err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(cfg.Root)
	if err != nil {
		return nil, err
	}
	m := &Manager{cfg: cfg, root: r, cats: map[string]Category{}, cache: newChecksumCache(cfg.CacheEntries),
		link: r.Link, rename: r.Rename}
	for _, c := range cfg.Categories {
		if _, err := CleanPath(c.Name); err != nil || strings.Contains(c.Name, "/") || c.Name == "." {
			r.Close()
			return nil, contracts.Errf(contracts.ErrInvalid, "invalid category name "+c.Name)
		}
		m.cats[c.Name] = c
		if err := r.MkdirAll(c.Name, 0o750); err != nil {
			r.Close()
			return nil, err
		}
	}
	// Temp and trash directories live inside each category so that
	// renames stay on one filesystem even when a category is a separate
	// mount (storage targets bind-mounted under the files root). Stale temp
	// files from a crash are discarded.
	for _, c := range cfg.Categories {
		_ = r.RemoveAll(path.Join(c.Name, tmpDirName))
		if err := r.MkdirAll(path.Join(c.Name, tmpDirName), 0o700); err != nil {
			r.Close()
			return nil, err
		}
		if cfg.Trash {
			if err := r.MkdirAll(path.Join(c.Name, trashDirName), 0o700); err != nil {
				r.Close()
				return nil, err
			}
		}
	}
	return m, nil
}

// Close releases the root handle.
func (m *Manager) Close() error { return m.root.Close() }

// Categories returns the configured categories in configuration order.
func (m *Manager) Categories() []Category { return slices.Clone(m.cfg.Categories) }

// CategoryOf returns the category for a relative path, if any.
func (m *Manager) CategoryOf(rel string) (Category, bool) {
	c, ok := m.cats[topLevel(rel)]
	return c, ok
}

func (m *Manager) entry(rel string, fi fs.FileInfo, symlink bool) Entry {
	e := Entry{
		Name:    fi.Name(),
		Path:    rel,
		Dir:     fi.IsDir(),
		Symlink: symlink,
		Size:    fi.Size(),
		ModTime: fi.ModTime().UTC(),
		Mode:    fi.Mode().String(),
	}
	if rel == "." {
		e.Name = ""
	}
	if c, ok := m.CategoryOf(rel); ok {
		e.Category = c.Name
		e.Protected = c.Protected
	}
	if e.Dir {
		e.Size = 0
	} else {
		e.Language = DetectLanguage(fi.Name())
	}
	return e
}

// Stat returns the entry for a path (symlinks are followed within the root).
func (m *Manager) Stat(ctx context.Context, p string) (Entry, error) {
	rel, err := CleanPath(p)
	if err != nil {
		return Entry{}, err
	}
	lfi, err := m.root.Lstat(rel)
	if err != nil {
		return Entry{}, mapFSError(err)
	}
	link := lfi.Mode()&fs.ModeSymlink != 0
	fi, err := m.root.Stat(rel)
	if err != nil {
		return Entry{}, mapFSError(err)
	}
	return m.entry(rel, fi, link), nil
}

// List returns one page of a directory listing sorted by name (directories
// are not grouped). cursor is the last name of the previous page.
func (m *Manager) List(ctx context.Context, dir, cursor string, limit int) (contracts.Page[Entry], error) {
	var page contracts.Page[Entry]
	rel, err := CleanPath(dir)
	if err != nil {
		return page, err
	}
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	f, err := m.root.Open(rel)
	if err != nil {
		return page, mapFSError(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return page, mapFSError(err)
	}
	if !fi.IsDir() {
		return page, contracts.Errf(contracts.ErrInvalid, "not a directory")
	}
	var ents []fs.DirEntry
	for len(ents) < m.cfg.MaxListItems {
		if err := ctx.Err(); err != nil {
			return page, err
		}
		chunk, err := f.ReadDir(256)
		ents = append(ents, chunk...)
		if err == io.EOF || len(chunk) == 0 {
			break
		}
		if err != nil {
			return page, mapFSError(err)
		}
	}
	if len(ents) > m.cfg.MaxListItems {
		ents = ents[:m.cfg.MaxListItems]
	}
	slices.SortFunc(ents, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	page.Items = []Entry{}
	for _, de := range ents {
		name := de.Name()
		if strings.HasPrefix(name, tmpDirName) || name == trashDirName {
			continue
		}
		if cursor != "" && name <= cursor {
			continue
		}
		if len(page.Items) == limit {
			page.NextCursor = page.Items[len(page.Items)-1].Name
			break
		}
		child := path.Join(rel, name)
		link := de.Type()&fs.ModeSymlink != 0
		info, err := m.root.Stat(child)
		if err != nil {
			// Dangling or escaping symlink: report the link itself.
			info, err = de.Info()
			if err != nil {
				continue
			}
		}
		page.Items = append(page.Items, m.entry(child, info, link))
	}
	return page, nil
}

// Mkdir creates a directory (and parents when parents is true).
func (m *Manager) Mkdir(ctx context.Context, p string, parents bool) (Entry, error) {
	rel, err := CleanPath(p)
	if err != nil {
		return Entry{}, err
	}
	if rel == "." {
		return Entry{}, contracts.Errf(contracts.ErrInvalid, "cannot create root")
	}
	if !strings.Contains(rel, "/") {
		return Entry{}, contracts.Errf(contracts.ErrInvalid, "top-level directories are the fixed categories")
	}
	if parents {
		err = m.root.MkdirAll(rel, 0o750)
	} else {
		err = m.root.Mkdir(rel, 0o750)
	}
	if err != nil {
		return Entry{}, mapFSError(err)
	}
	return m.Stat(ctx, rel)
}

// UploadOptions control Upload.
type UploadOptions struct {
	Overwrite      bool
	ExpectedSHA256 string // optional hex; mismatch aborts the upload
}

// UploadResult is returned by Upload.
type UploadResult struct {
	Entry
	SHA256 string `json:"sha256"`
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Upload streams r into p atomically. The data is written to a private temp
// file, fsynced, and only then moved into place. On any error (size limit,
// checksum mismatch, cancellation) the destination is untouched.
func (m *Manager) Upload(ctx context.Context, p string, r io.Reader, opts UploadOptions) (UploadResult, error) {
	return m.upload(ctx, p, r, opts, m.cfg.MaxUploadSize)
}

func (m *Manager) upload(ctx context.Context, p string, r io.Reader, opts UploadOptions, limit int64) (UploadResult, error) {
	rel, err := CleanPath(p)
	if err != nil {
		return UploadResult{}, err
	}
	if rel == "." || !strings.Contains(rel, "/") {
		return UploadResult{}, contracts.Errf(contracts.ErrInvalid, "files must be stored inside a category directory")
	}
	if pfi, err := m.root.Stat(path.Dir(rel)); err != nil {
		return UploadResult{}, mapFSError(err)
	} else if !pfi.IsDir() {
		return UploadResult{}, contracts.Errf(contracts.ErrInvalid, "parent is not a directory")
	}
	if fi, err := m.root.Lstat(rel); err == nil {
		if fi.IsDir() {
			return UploadResult{}, contracts.Errf(contracts.ErrConflict, "a directory exists at that path")
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			return UploadResult{}, contracts.Errf(contracts.ErrInvalid, "refusing to overwrite a symbolic link")
		}
		if !opts.Overwrite {
			return UploadResult{}, contracts.Errf(contracts.ErrConflict, "file exists")
		}
	}
	tmp := path.Join(topLevel(rel), tmpDirName, "up-"+randHex(8))
	if _, ok := m.cats[topLevel(rel)]; !ok {
		// Uncategorised top-level directory: stage next to the target.
		tmp = path.Join(path.Dir(rel), tmpDirName+"-up-"+randHex(8))
	}
	f, err := m.root.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return UploadResult{}, mapFSError(err)
	}
	committed := false
	defer func() {
		if !committed {
			f.Close()
			_ = m.root.Remove(tmp)
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(ctxReader{ctx, r}, limit+1))
	if err != nil {
		if ctx.Err() != nil {
			return UploadResult{}, ctx.Err()
		}
		return UploadResult{}, mapFSError(err)
	}
	if n > limit {
		e := contracts.Errf(contracts.ErrResourceLimit, "upload exceeds size limit")
		e.Details = map[string]any{"limit": limit}
		return UploadResult{}, e
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if opts.ExpectedSHA256 != "" && !strings.EqualFold(opts.ExpectedSHA256, sum) {
		e := contracts.Errf(contracts.ErrInvalid, "checksum mismatch")
		e.Details = map[string]any{"sha256": sum}
		return UploadResult{}, e
	}
	if err := f.Sync(); err != nil {
		return UploadResult{}, mapFSError(err)
	}
	if err := f.Close(); err != nil {
		return UploadResult{}, mapFSError(err)
	}
	committed = true
	if err := m.place(tmp, rel, opts.Overwrite); err != nil {
		_ = m.root.Remove(tmp)
		return UploadResult{}, mapFSError(err)
	}
	ent, err := m.Stat(ctx, rel)
	if err != nil {
		return UploadResult{}, err
	}
	m.cache.put(rel, ent.Size, ent.ModTime, Checksums{SHA256: sum})
	return UploadResult{Entry: ent, SHA256: sum}, nil
}

// linkUnsupported reports errors meaning "hard links are not available
// here" (FAT/exFAT, CIFS, cross-device), as opposed to "target exists".
func linkUnsupported(err error) bool {
	return errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) || errors.Is(err, syscall.EXDEV) ||
		errors.Is(err, syscall.EMLINK) || errors.Is(err, syscall.ENOSYS)
}

// place moves the regular file src to dst on the same filesystem. Without
// overwrite it hard-links (atomic no-clobber) and removes src; where links
// are unsupported it falls back to Lstat+Rename, which leaves a small race
// window in which a concurrently created dst could be replaced.
func (m *Manager) place(src, dst string, overwrite bool) error {
	if overwrite {
		return m.rename(src, dst)
	}
	err := m.link(src, dst)
	if err == nil {
		return m.root.Remove(src)
	}
	if !linkUnsupported(err) {
		return err
	}
	if _, err := m.root.Lstat(dst); err == nil {
		return fs.ErrExist
	}
	return m.rename(src, dst)
}

// Open opens a regular file for reading (download). Caller closes it.
func (m *Manager) Open(ctx context.Context, p string) (*os.File, Entry, error) {
	rel, err := CleanPath(p)
	if err != nil {
		return nil, Entry{}, err
	}
	f, err := m.root.Open(rel)
	if err != nil {
		return nil, Entry{}, mapFSError(err)
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, Entry{}, mapFSError(err)
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, Entry{}, contracts.Errf(contracts.ErrInvalid, "not a regular file")
	}
	return f, m.entry(rel, fi, false), nil
}

func (m *Manager) guardMutable(rel string) error {
	if rel == "." {
		return contracts.Errf(contracts.ErrInvalid, "cannot modify the root")
	}
	if !strings.Contains(rel, "/") {
		if _, ok := m.cats[rel]; ok {
			return contracts.Errf(contracts.ErrInvalid, "category directories cannot be moved or deleted")
		}
	}
	return nil
}

// Move renames/moves a file or directory. Without overwrite, an existing
// destination yields a conflict.
func (m *Manager) Move(ctx context.Context, from, to string, overwrite bool) (Entry, error) {
	src, err := CleanPath(from)
	if err != nil {
		return Entry{}, err
	}
	dst, err := CleanPath(to)
	if err != nil {
		return Entry{}, err
	}
	if err := m.guardMutable(src); err != nil {
		return Entry{}, err
	}
	if err := m.guardMutable(dst); err != nil {
		return Entry{}, err
	}
	if !strings.Contains(dst, "/") {
		return Entry{}, contracts.Errf(contracts.ErrInvalid, "destination must be inside a category directory")
	}
	if src == dst {
		return m.Stat(ctx, dst)
	}
	if strings.HasPrefix(dst, src+"/") {
		return Entry{}, contracts.Errf(contracts.ErrInvalid, "cannot move a directory into itself")
	}
	sfi, err := m.root.Lstat(src)
	if err != nil {
		return Entry{}, mapFSError(err)
	}
	if dfi, err := m.root.Lstat(dst); err == nil {
		if !overwrite {
			return Entry{}, contracts.Errf(contracts.ErrConflict, "destination exists")
		}
		if dfi.IsDir() {
			return Entry{}, contracts.Errf(contracts.ErrConflict, "destination is a directory")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Entry{}, mapFSError(err)
	}
	if sfi.Mode().IsRegular() {
		err = m.place(src, dst, overwrite)
	} else {
		err = m.rename(src, dst)
	}
	if errors.Is(err, syscall.EXDEV) {
		// Categories on different storage targets: copy, then remove.
		if !sfi.Mode().IsRegular() {
			return Entry{}, contracts.Errf(contracts.ErrInvalid, "directories cannot be moved across storage targets")
		}
		return m.copyMove(ctx, src, dst, overwrite)
	}
	if err != nil {
		return Entry{}, mapFSError(err)
	}
	return m.Stat(ctx, dst)
}

// copyMove streams src into dst via the atomic upload path, then removes src.
func (m *Manager) copyMove(ctx context.Context, src, dst string, overwrite bool) (Entry, error) {
	f, err := m.root.Open(src)
	if err != nil {
		return Entry{}, mapFSError(err)
	}
	res, err := m.upload(ctx, dst, f, UploadOptions{Overwrite: overwrite}, 1<<62)
	f.Close()
	if err != nil {
		return Entry{}, err
	}
	if err := m.root.Remove(src); err != nil {
		return Entry{}, mapFSError(err)
	}
	return res.Entry, nil
}

// DeleteOptions control Delete.
type DeleteOptions struct {
	Recursive bool // required for non-empty directories
	Permanent bool // bypass trash
}

// Delete removes a file or directory. With trash enabled (and !Permanent)
// the entry is moved to the trash instead.
func (m *Manager) Delete(ctx context.Context, p string, opts DeleteOptions) error {
	rel, err := CleanPath(p)
	if err != nil {
		return err
	}
	if err := m.guardMutable(rel); err != nil {
		return err
	}
	fi, err := m.root.Lstat(rel)
	if err != nil {
		return mapFSError(err)
	}
	if fi.IsDir() && !opts.Recursive {
		d, err := m.root.Open(rel)
		if err != nil {
			return mapFSError(err)
		}
		names, _ := d.Readdirnames(1)
		d.Close()
		if len(names) > 0 {
			return contracts.Errf(contracts.ErrConflict, "directory not empty")
		}
	}
	if m.cfg.Trash && !opts.Permanent {
		id := m.cfg.Now().UTC().Format("20060102T150405Z") + "-" + randHex(4)
		dir := path.Join(topLevel(rel), trashDirName, id)
		if _, ok := m.cats[topLevel(rel)]; !ok {
			return contracts.Errf(contracts.ErrInvalid, "trash is only available inside category directories; use permanent=1")
		}
		if err := m.root.Mkdir(dir, 0o700); err != nil {
			return mapFSError(err)
		}
		if err := m.root.WriteFile(path.Join(dir, "path"), []byte(rel), 0o600); err != nil {
			return mapFSError(err)
		}
		return mapFSError(m.root.Rename(rel, path.Join(dir, "item")))
	}
	if fi.IsDir() {
		return mapFSError(m.root.RemoveAll(rel))
	}
	return mapFSError(m.root.Remove(rel))
}

// TrashItem is one trashed deletion batch.
type TrashItem struct {
	ID        string    `json:"id"`
	Path      string    `json:"path"`
	DeletedAt time.Time `json:"deleted_at"`
	dir       string    // root-relative trash entry directory
}

// ListTrash returns the trashed items (bounded by MaxListItems).
func (m *Manager) ListTrash(ctx context.Context) ([]TrashItem, error) {
	out := []TrashItem{}
	if !m.cfg.Trash {
		return out, nil
	}
	for _, c := range m.cfg.Categories {
		tdir := path.Join(c.Name, trashDirName)
		d, err := m.root.Open(tdir)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, mapFSError(err)
		}
		ids, err := d.Readdirnames(m.cfg.MaxListItems)
		d.Close()
		if err != nil && err != io.EOF {
			return nil, mapFSError(err)
		}
		for _, id := range ids {
			ts, _, _ := strings.Cut(id, "-")
			t, _ := time.Parse("20060102T150405Z", ts)
			orig, err := m.root.ReadFile(path.Join(tdir, id, "path"))
			if err != nil {
				continue
			}
			out = append(out, TrashItem{ID: id, Path: string(orig), DeletedAt: t, dir: path.Join(tdir, id)})
		}
	}
	slices.SortFunc(out, func(a, b TrashItem) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

// Restore moves a trashed item back to its original path.
func (m *Manager) Restore(ctx context.Context, id string) (Entry, error) {
	if id == "" || strings.ContainsAny(id, "/\\") || id == "." || id == ".." {
		return Entry{}, contracts.Errf(contracts.ErrInvalid, "invalid trash id")
	}
	items, err := m.ListTrash(ctx)
	if err != nil {
		return Entry{}, err
	}
	for _, it := range items {
		if it.ID != id {
			continue
		}
		rel, err := CleanPath(it.Path)
		if err != nil || !strings.Contains(rel, "/") {
			return Entry{}, contracts.Errf(contracts.ErrInvalid, "cannot determine original path")
		}
		if _, err := m.root.Lstat(rel); err == nil {
			return Entry{}, contracts.Errf(contracts.ErrConflict, "original path is occupied")
		}
		if err := m.root.MkdirAll(path.Dir(rel), 0o750); err != nil {
			return Entry{}, mapFSError(err)
		}
		if err := m.root.Rename(path.Join(it.dir, "item"), rel); err != nil {
			return Entry{}, mapFSError(err)
		}
		_ = m.root.RemoveAll(it.dir)
		return m.Stat(ctx, rel)
	}
	return Entry{}, contracts.Errf(contracts.ErrNotFound, "trash item not found")
}

// EmptyTrash permanently deletes trashed items older than olderThan
// (0 = all). It returns the number of items removed.
func (m *Manager) EmptyTrash(ctx context.Context, olderThan time.Duration) (int, error) {
	items, err := m.ListTrash(ctx)
	if err != nil {
		return 0, err
	}
	cut := m.cfg.Now().Add(-olderThan)
	n := 0
	for _, it := range items {
		if olderThan > 0 && !it.DeletedAt.Before(cut) {
			continue
		}
		if err := m.root.RemoveAll(it.dir); err != nil {
			return n, mapFSError(err)
		}
		n++
	}
	return n, nil
}
