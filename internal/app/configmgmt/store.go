package configmgmt

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Page size bounds for list endpoints.
const (
	defaultPageSize = 50
	maxPageSize     = 500
)

var deviceIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ValidDeviceID reports whether id is safe to use as a directory name.
func ValidDeviceID(id string) bool {
	return deviceIDRE.MatchString(id) && !strings.Contains(id, "..")
}

func newID(prefix string) string {
	var b [5]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s%016x%s", prefix, uint64(time.Now().UnixNano()), hex.EncodeToString(b[:]))
}

func pageBounds(limit int) int {
	if limit <= 0 {
		return defaultPageSize
	}
	if limit > maxPageSize {
		return maxPageSize
	}
	return limit
}

// FSConfigStore stores configs as files/configs/<device>/<ts>-<reason>.conf
// with a sibling .json metadata file. IDs are "<device>~<ts>-<reason>".
type FSConfigStore struct {
	root    string // .../files/configs
	relBase string // path prefix recorded in ConfigMeta.Path ("configs")
	now     func() time.Time
	mu      sync.Mutex // serializes name allocation
}

// NewFSConfigStore creates the store rooted at filesRoot/configs.
func NewFSConfigStore(filesRoot string) (*FSConfigStore, error) {
	root := filepath.Join(filesRoot, "configs")
	if err := os.MkdirAll(filepath.Join(root, ".tmp"), 0o750); err != nil {
		return nil, err
	}
	return &FSConfigStore{root: root, relBase: "configs", now: contracts.Now}, nil
}

// TempDir implements ConfigStore; it lives on the same filesystem as the
// store so a commit is an atomic rename and never lands on tmpfs.
func (s *FSConfigStore) TempDir() string { return filepath.Join(s.root, ".tmp") }

func splitConfigID(id string) (device, stem string, ok bool) {
	device, stem, ok = strings.Cut(id, "~")
	if !ok || !ValidDeviceID(device) || stem == "" || strings.ContainsAny(stem, `/\`) || strings.Contains(stem, "..") {
		return "", "", false
	}
	return device, stem, true
}

const tsLayout = "20060102T150405.000000000Z"

// Put implements ConfigStore.
func (s *FSConfigStore) Put(ctx context.Context, meta ConfigMeta, r io.Reader) (ConfigMeta, error) {
	if !ValidDeviceID(meta.DeviceID) {
		return meta, contracts.Errf(contracts.ErrInvalid, "invalid device id")
	}
	if !meta.Reason.valid() {
		return meta, contracts.Errf(contracts.ErrInvalid, "invalid reason")
	}
	if meta.CapturedAt.IsZero() {
		meta.CapturedAt = s.now()
	}
	meta.CapturedAt = meta.CapturedAt.UTC()
	dir := filepath.Join(s.root, meta.DeviceID)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return meta, err
	}
	tmp, err := os.CreateTemp(s.TempDir(), "put-*")
	if err != nil {
		return meta, err
	}
	defer os.Remove(tmp.Name())
	h := sha256.New()
	cw := &countingWriter{}
	if _, err := io.Copy(io.MultiWriter(tmp, h, cw), ctxReader{ctx, r}); err != nil {
		tmp.Close()
		return meta, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return meta, err
	}
	if err := tmp.Close(); err != nil {
		return meta, err
	}
	meta.SHA256 = hex.EncodeToString(h.Sum(nil))
	meta.Size = cw.n
	meta.Lines = cw.lines
	if cw.n > 0 && !cw.lastNL {
		meta.Lines++
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	base := meta.CapturedAt.Format(tsLayout) + "-" + string(meta.Reason)
	stem := base
	for i := 2; ; i++ {
		if _, err := os.Stat(filepath.Join(dir, stem+".conf")); errors.Is(err, fs.ErrNotExist) {
			break
		}
		stem = fmt.Sprintf("%s-%d", base, i)
	}
	meta.ID = meta.DeviceID + "~" + stem
	meta.Path = filepath.ToSlash(filepath.Join(s.relBase, meta.DeviceID, stem+".conf"))
	if err := os.Rename(tmp.Name(), filepath.Join(dir, stem+".conf")); err != nil {
		return meta, err
	}
	if err := writeJSONAtomic(filepath.Join(dir, stem+".json"), meta); err != nil {
		os.Remove(filepath.Join(dir, stem+".conf"))
		return meta, err
	}
	return meta, nil
}

// Get implements ConfigStore.
func (s *FSConfigStore) Get(_ context.Context, id string) (ConfigMeta, error) {
	device, stem, ok := splitConfigID(id)
	if !ok {
		return ConfigMeta{}, contracts.Errf(contracts.ErrNotFound, "config not found")
	}
	var m ConfigMeta
	if err := readJSON(filepath.Join(s.root, device, stem+".json"), &m); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return m, contracts.Errf(contracts.ErrNotFound, "config not found")
		}
		return m, err
	}
	return m, nil
}

// Open implements ConfigStore.
func (s *FSConfigStore) Open(ctx context.Context, id string) (io.ReadCloser, error) {
	if _, err := s.Get(ctx, id); err != nil {
		return nil, err
	}
	device, stem, _ := splitConfigID(id)
	return os.Open(filepath.Join(s.root, device, stem+".conf"))
}

type stemRef struct{ device, stem string }

func (s *FSConfigStore) stems(deviceID string) ([]stemRef, error) {
	var devices []string
	if deviceID != "" {
		if !ValidDeviceID(deviceID) {
			return nil, contracts.Errf(contracts.ErrInvalid, "invalid device id")
		}
		devices = []string{deviceID}
	} else {
		ents, err := os.ReadDir(s.root)
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			if e.IsDir() && ValidDeviceID(e.Name()) {
				devices = append(devices, e.Name())
			}
		}
	}
	var out []stemRef
	for _, d := range devices {
		ents, err := os.ReadDir(filepath.Join(s.root, d))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			if n, ok := strings.CutSuffix(e.Name(), ".json"); ok && !e.IsDir() {
				out = append(out, stemRef{d, n})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].stem != out[j].stem {
			return out[i].stem > out[j].stem
		}
		return out[i].device < out[j].device
	})
	return out, nil
}

// List implements ConfigStore (newest first, cursor = last returned ID).
func (s *FSConfigStore) List(ctx context.Context, deviceID, cursor string, limit int) (contracts.Page[ConfigMeta], error) {
	limit = pageBounds(limit)
	page := contracts.Page[ConfigMeta]{Items: []ConfigMeta{}}
	refs, err := s.stems(deviceID)
	if err != nil {
		return page, err
	}
	start := 0
	if cursor != "" {
		start = len(refs)
		for i, r := range refs {
			if r.device+"~"+r.stem == cursor {
				start = i + 1
				break
			}
		}
	}
	for i := start; i < len(refs); i++ {
		if len(page.Items) == limit {
			page.NextCursor = page.Items[len(page.Items)-1].ID
			break
		}
		m, err := s.Get(ctx, refs[i].device+"~"+refs[i].stem)
		if err != nil {
			continue // unreadable metadata is skipped, not fatal
		}
		page.Items = append(page.Items, m)
	}
	return page, nil
}

// Latest implements ConfigStore.
func (s *FSConfigStore) Latest(ctx context.Context, deviceID string) (ConfigMeta, error) {
	refs, err := s.stems(deviceID)
	if err != nil {
		return ConfigMeta{}, err
	}
	for _, r := range refs {
		if strings.HasSuffix(r.stem, "-"+string(ReasonCandidate)) || strings.Contains(r.stem, "-"+string(ReasonCandidate)+"-") {
			continue
		}
		m, err := s.Get(ctx, r.device+"~"+r.stem)
		if err == nil && m.Reason != ReasonCandidate {
			return m, nil
		}
	}
	return ConfigMeta{}, contracts.Errf(contracts.ErrNotFound, "no captured config for device")
}

type countingWriter struct {
	n      int64
	lines  int
	lastNL bool
}

func (c *countingWriter) Write(b []byte) (int, error) {
	c.n += int64(len(b))
	c.lines += bytes.Count(b, []byte{'\n'})
	if len(b) > 0 {
		c.lastNL = b[len(b)-1] == '\n'
	}
	return len(b), nil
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

func writeJSONAtomic(path string, v any) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	bw := bufio.NewWriter(tmp)
	enc := json.NewEncoder(bw)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		tmp.Close()
		return err
	}
	if err := bw.Flush(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// FileChangeStore persists change records as one JSON file per change.
type FileChangeStore struct {
	dir string
	mu  sync.Mutex
}

var changeIDRE = regexp.MustCompile(`^chg_[0-9a-f]{26}$`)

// NewFileChangeStore stores change records under dir.
func NewFileChangeStore(dir string) (*FileChangeStore, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	return &FileChangeStore{dir: dir}, nil
}

func (s *FileChangeStore) path(id string) (string, bool) {
	if !changeIDRE.MatchString(id) {
		return "", false
	}
	return filepath.Join(s.dir, id+".json"), true
}

// Create implements ChangeStore.
func (s *FileChangeStore) Create(_ context.Context, c *Change) error {
	p, ok := s.path(c.ID)
	if !ok {
		return contracts.Errf(contracts.ErrInvalid, "invalid change id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := os.Stat(p); err == nil {
		return contracts.Errf(contracts.ErrConflict, "change exists")
	}
	return writeJSONAtomic(p, c)
}

// Update implements ChangeStore.
func (s *FileChangeStore) Update(_ context.Context, c *Change) error {
	p, ok := s.path(c.ID)
	if !ok {
		return contracts.Errf(contracts.ErrNotFound, "change not found")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := os.Stat(p); err != nil {
		return contracts.Errf(contracts.ErrNotFound, "change not found")
	}
	return writeJSONAtomic(p, c)
}

// Get implements ChangeStore.
func (s *FileChangeStore) Get(_ context.Context, id string) (*Change, error) {
	p, ok := s.path(id)
	if !ok {
		return nil, contracts.Errf(contracts.ErrNotFound, "change not found")
	}
	var c Change
	if err := readJSON(p, &c); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, contracts.Errf(contracts.ErrNotFound, "change not found")
		}
		return nil, err
	}
	return &c, nil
}

// List implements ChangeStore (newest first; IDs sort by creation time).
func (s *FileChangeStore) List(ctx context.Context, deviceID, cursor string, limit int) (contracts.Page[*Change], error) {
	limit = pageBounds(limit)
	page := contracts.Page[*Change]{Items: []*Change{}}
	ents, err := os.ReadDir(s.dir)
	if err != nil {
		return page, err
	}
	var ids []string
	for _, e := range ents {
		if id, ok := strings.CutSuffix(e.Name(), ".json"); ok && changeIDRE.MatchString(id) {
			ids = append(ids, id)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(ids)))
	for _, id := range ids {
		if cursor != "" && id >= cursor {
			continue
		}
		c, err := s.Get(ctx, id)
		if err != nil || deviceID != "" && c.DeviceID != deviceID {
			continue
		}
		if len(page.Items) == limit {
			page.NextCursor = page.Items[len(page.Items)-1].ID
			break
		}
		page.Items = append(page.Items, c)
	}
	return page, nil
}
