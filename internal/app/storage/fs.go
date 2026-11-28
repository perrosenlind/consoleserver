package storage

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// FileInfo is one regular file seen by the retention engine.
type FileInfo struct {
	Path    string    `json:"path"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mtime"`
}

// Usage is filesystem capacity in bytes.
type Usage struct {
	Total uint64 `json:"total"`
	Free  uint64 `json:"free"`  // free blocks including root-reserved
	Avail uint64 `json:"avail"` // available to unprivileged users
}

// Used is the number of bytes not available to unprivileged users.
func (u Usage) Used() uint64 {
	if u.Avail > u.Total {
		return 0
	}
	return u.Total - u.Avail
}

// UsedPercent is Used()/Total in percent (0 when Total is 0).
func (u Usage) UsedPercent() float64 {
	if u.Total == 0 {
		return 0
	}
	return float64(u.Used()) * 100 / float64(u.Total)
}

// FS is the filesystem abstraction used by the manager and engine.
type FS interface {
	// List returns regular files under root, recursively, in lexical order,
	// stopping after limit entries (truncated=true). A missing root yields no
	// files and no error. Symlinks are not followed.
	List(ctx context.Context, root string, limit int) (files []FileInfo, truncated bool, err error)
	Remove(path string) error
	Usage(path string) (Usage, error)
}

// OSFS is the real filesystem.
type OSFS struct{}

var _ FS = OSFS{}

// List implements FS.
func (OSFS) List(ctx context.Context, root string, limit int) ([]FileInfo, bool, error) {
	var out []FileInfo
	truncated := false
	errStop := errors.New("stop")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == root && errors.Is(err, fs.ErrNotExist) {
				return fs.SkipAll
			}
			if d != nil && d.IsDir() && p != root {
				return fs.SkipDir // unreadable subdir: skip, keep going
			}
			if p == root {
				return err
			}
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil // vanished between readdir and stat
		}
		if limit > 0 && len(out) >= limit {
			truncated = true
			return errStop
		}
		out = append(out, FileInfo{Path: p, Size: info.Size(), ModTime: info.ModTime().UTC()})
		return nil
	})
	if err != nil && !errors.Is(err, errStop) {
		return nil, false, err
	}
	return out, truncated, nil
}

// Remove implements FS.
func (OSFS) Remove(path string) error { return os.Remove(path) }

// Usage implements FS.
func (OSFS) Usage(path string) (Usage, error) { return statfs(path) }
