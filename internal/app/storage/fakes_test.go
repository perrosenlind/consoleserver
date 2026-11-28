package storage

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// fakeFS is an in-memory FS. Usage per filesystem: Total is fixed; used is
// Base plus the sum of file sizes.
type fakeFS struct {
	mu        sync.Mutex
	files     map[string]FileInfo
	total     uint64
	base      uint64
	listErr   map[string]error
	usageErr  error
	removeErr map[string]error
	removed   []string
}

func newFakeFS(total, base uint64) *fakeFS {
	return &fakeFS{files: map[string]FileInfo{}, total: total, base: base, listErr: map[string]error{}, removeErr: map[string]error{}}
}

func (f *fakeFS) add(path string, size int64, mtime time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.files[path] = FileInfo{Path: path, Size: size, ModTime: mtime}
}

func (f *fakeFS) has(path string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.files[path]
	return ok
}

func (f *fakeFS) List(ctx context.Context, root string, limit int) ([]FileInfo, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.listErr[root]; err != nil {
		return nil, false, err
	}
	var out []FileInfo
	for p, fi := range f.files {
		if strings.HasPrefix(p, root+"/") {
			out = append(out, fi)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	if limit > 0 && len(out) > limit {
		return out[:limit], true, nil
	}
	return out, false, nil
}

func (f *fakeFS) Remove(path string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.removeErr[path]; err != nil {
		return err
	}
	if _, ok := f.files[path]; !ok {
		return errors.New("no such file")
	}
	delete(f.files, path)
	f.removed = append(f.removed, path)
	return nil
}

func (f *fakeFS) Usage(string) (Usage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.usageErr != nil {
		return Usage{}, f.usageErr
	}
	used := f.base
	for _, fi := range f.files {
		used += uint64(fi.Size)
	}
	free := uint64(0)
	if used < f.total {
		free = f.total - used
	}
	return Usage{Total: f.total, Free: free, Avail: free}, nil
}

type fakeMounter struct {
	mu       sync.Mutex
	mounted  map[string]bool
	mountErr error
	checkErr error
	mounts   []string
}

func (m *fakeMounter) Mount(_ context.Context, t Target) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.mountErr != nil {
		return m.mountErr
	}
	if m.mounted == nil {
		m.mounted = map[string]bool{}
	}
	m.mounted[t.MountPoint] = true
	m.mounts = append(m.mounts, t.ID)
	return nil
}

func (m *fakeMounter) Unmount(_ context.Context, mp string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.mounted, mp)
	return nil
}

func (m *fakeMounter) IsMounted(_ context.Context, mp string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.checkErr != nil {
		return false, m.checkErr
	}
	return m.mounted[mp], nil
}

type eventRec struct {
	mu  sync.Mutex
	evs []contracts.Event
}

func (r *eventRec) Emit(ev contracts.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = append(r.evs, ev)
}

func (r *eventRec) types() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.evs {
		out = append(out, e.Type)
	}
	return out
}

func (r *eventRec) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = nil
}

var t0 = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func fixedClock(t time.Time) func() time.Time { return func() time.Time { return t } }
