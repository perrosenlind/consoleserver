package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// MemoryStore is an in-memory RunStore with optional JSON snapshots: when
// Dir is set, every SaveRun atomically writes <dir>/<run-id>.json, and
// OpenMemoryStore reloads them. Finished runs beyond MaxRuns are evicted
// (oldest first) from memory and disk.
type MemoryStore struct {
	mu      sync.Mutex
	runs    map[string][]byte // JSON snapshots
	created map[string]int64
	dir     string
	maxRuns int
}

// DefaultMaxRuns bounds the number of retained runs.
const DefaultMaxRuns = 1000

// NewMemoryStore returns a store without persistence.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{runs: map[string][]byte{}, created: map[string]int64{}, maxRuns: DefaultMaxRuns}
}

// OpenMemoryStore returns a store that snapshots runs to dir (created 0700)
// and loads existing snapshots. maxRuns <= 0 means DefaultMaxRuns.
func OpenMemoryStore(dir string, maxRuns int) (*MemoryStore, error) {
	s := NewMemoryStore()
	if maxRuns > 0 {
		s.maxRuns = maxRuns
	}
	s.dir = dir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		r, err := decodeRun(b)
		if err != nil || r.ID == "" {
			continue // skip corrupt snapshot
		}
		s.runs[r.ID] = b
		s.created[r.ID] = r.CreatedAt.UnixNano()
	}
	return s, nil
}

var validRunID = func(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (s *MemoryStore) SaveRun(ctx context.Context, r *Run) error {
	if !validRunID(r.ID) {
		return contracts.Errf(contracts.ErrInvalid, "bad run id")
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dir != "" {
		if err := writeAtomic(filepath.Join(s.dir, r.ID+".json"), b); err != nil {
			return err
		}
	}
	s.runs[r.ID] = b
	s.created[r.ID] = r.CreatedAt.UnixNano()
	s.evictLocked()
	return nil
}

func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *MemoryStore) evictLocked() {
	if len(s.runs) <= s.maxRuns {
		return
	}
	type item struct {
		id string
		ts int64
	}
	var fin []item
	for id, b := range s.runs {
		var head struct {
			Status RunStatus `json:"status"`
		}
		_ = json.Unmarshal(b, &head)
		if head.Status.Terminal() {
			fin = append(fin, item{id, s.created[id]})
		}
	}
	sort.Slice(fin, func(i, j int) bool { return fin[i].ts < fin[j].ts })
	for _, it := range fin {
		if len(s.runs) <= s.maxRuns {
			break
		}
		delete(s.runs, it.id)
		delete(s.created, it.id)
		if s.dir != "" {
			_ = os.Remove(filepath.Join(s.dir, it.id+".json"))
		}
	}
}

func (s *MemoryStore) GetRun(ctx context.Context, id string) (*Run, error) {
	s.mu.Lock()
	b, ok := s.runs[id]
	s.mu.Unlock()
	if !ok {
		return nil, contracts.Errf(contracts.ErrNotFound, fmt.Sprintf("run %q not found", id))
	}
	return decodeRun(b)
}

func (s *MemoryStore) ListRuns(ctx context.Context, f RunFilter) ([]*Run, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	s.mu.Lock()
	snaps := make([][]byte, 0, len(s.runs))
	for _, b := range s.runs {
		snaps = append(snaps, b)
	}
	s.mu.Unlock()
	var out []*Run
	for _, b := range snaps {
		r, err := decodeRun(b)
		if err != nil {
			continue
		}
		if f.WorkflowID != "" && r.WorkflowID != f.WorkflowID {
			continue
		}
		if f.Unfinished && r.Status.Terminal() {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
