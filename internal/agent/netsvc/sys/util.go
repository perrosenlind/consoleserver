package sys

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"sync"
)

// LoadJSON decodes the JSON file at path into v. found is false (and err
// nil) when the file does not exist.
func LoadJSON(fs FS, path string, v any) (found bool, err error) {
	b, err := fs.ReadFile(path)
	if err != nil {
		if IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return true, fmt.Errorf("decode %s: %w", path, err)
	}
	return true, nil
}

// SaveJSON atomically writes v as indented JSON to path.
func SaveJSON(fs FS, path string, v any, perm os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return fs.WriteFile(path, append(b, '\n'), perm)
}

// Management answers whether an interface carries the management plane
// (the interface the web UI/API listens on, or holds the default route the
// operator reaches the box through). Changes that could cut the operator off
// must consult it.
type Management interface {
	IsManagement(iface string) bool
	Interfaces() []string
}

// ManagementSet is a mutable, concurrency-safe Management implementation.
type ManagementSet struct {
	mu    sync.RWMutex
	names []string
}

// NewManagementSet returns a set containing names.
func NewManagementSet(names ...string) *ManagementSet {
	m := &ManagementSet{}
	m.Set(names...)
	return m
}

// Set replaces the management interface names.
func (m *ManagementSet) Set(names ...string) {
	c := slices.Clone(names)
	slices.Sort(c)
	c = slices.Compact(c)
	m.mu.Lock()
	m.names = c
	m.mu.Unlock()
}

func (m *ManagementSet) IsManagement(iface string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Contains(m.names, iface)
}

func (m *ManagementSet) Interfaces() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return slices.Clone(m.names)
}

var ifaceNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,14}$`)

// ValidIfaceName reports whether s is a syntactically valid Linux interface
// name (max 15 chars, no slashes or whitespace). Every interface name taken
// from a request must pass this before it reaches a command line or config.
func ValidIfaceName(s string) bool { return ifaceNameRE.MatchString(s) && s != "." && s != ".." }

var idRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

// ValidID reports whether s is a safe service/capture identifier usable in
// file names (letters, digits, '-', '_', max 64).
func ValidID(s string) bool { return idRE.MatchString(s) }
