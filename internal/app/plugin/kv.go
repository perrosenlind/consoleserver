package plugin

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// MaxKVKey is the longest allowed KV key.
const MaxKVKey = 128

// kvStore is a plugin's private persistent key-value store. It is namespaced
// by construction (one file per plugin) and bounded by a byte quota counting
// keys plus values.
type kvStore struct {
	mu    sync.Mutex
	path  string // "" = memory only
	quota int
	used  int
	data  map[string][]byte
}

func openKV(path string, quota int) (*kvStore, error) {
	s := &kvStore{path: path, quota: quota, data: map[string][]byte{}}
	if path == "" {
		return s, nil
	}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return s, nil
	case err != nil:
		return nil, fmt.Errorf("kv: %w", err)
	}
	if err := json.Unmarshal(b, &s.data); err != nil {
		return nil, fmt.Errorf("kv: corrupt store: %w", err)
	}
	if s.data == nil {
		s.data = map[string][]byte{}
	}
	for k, v := range s.data {
		s.used += len(k) + len(v)
	}
	return s, nil
}

func validKey(k string) error {
	if k == "" || len(k) > MaxKVKey {
		return herr(StatusInvalid, "key must be 1-%d bytes", MaxKVKey)
	}
	return nil
}

func (s *kvStore) Get(k string) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.data[k]
	return v, ok
}

func (s *kvStore) Set(k string, v []byte) error {
	if err := validKey(k); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, had := s.data[k]
	used := s.used + len(k) + len(v)
	if had {
		used -= len(k) + len(old)
	}
	if used > s.quota {
		return herr(StatusQuota, "kv quota of %d bytes exceeded", s.quota)
	}
	s.data[k] = append([]byte(nil), v...)
	if err := s.persist(); err != nil {
		if had {
			s.data[k] = old
		} else {
			delete(s.data, k)
		}
		return herr(StatusInternal, "kv persist: %v", err)
	}
	s.used = used
	return nil
}

func (s *kvStore) Delete(k string) error {
	if err := validKey(k); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old, had := s.data[k]
	if !had {
		return nil
	}
	delete(s.data, k)
	if err := s.persist(); err != nil {
		s.data[k] = old
		return herr(StatusInternal, "kv persist: %v", err)
	}
	s.used -= len(k) + len(old)
	return nil
}

func (s *kvStore) persist() error {
	if s.path == "" {
		return nil
	}
	b, err := json.Marshal(s.data)
	if err != nil {
		return err
	}
	return writeFileAtomic(s.path, b, 0o600)
}

// writeFileAtomic writes via a temp file + fsync + rename in the same dir.
func writeFileAtomic(path string, b []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(b)
	if werr == nil {
		werr = f.Sync()
	}
	cerr := f.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmp, mode)
	}
	if werr == nil {
		werr = os.Rename(tmp, path)
	}
	if werr != nil {
		_ = os.Remove(tmp)
	}
	return werr
}
