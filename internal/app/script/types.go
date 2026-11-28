// Package script is the script library and runner (§39): reusable shell
// (/bin/sh) and Python 3 scripts with typed parameters, bounded output,
// timeouts that kill the whole process group, and JSON outputs for
// workflow steps.
package script

import (
	"context"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Limits.
const (
	MaxScripts     = 500
	MaxBodyBytes   = 256 << 10
	MaxParams      = 32
	MaxTimeout     = time.Hour
	DefaultTimeout = 60 * time.Second
)

// Language of a script.
type Language string

const (
	LangShell  Language = "sh"
	LangPython Language = "python"
)

// ParamType mirrors the workflow input types (§37).
type ParamType string

const (
	PText        ParamType = "text"
	PInteger     ParamType = "integer"
	PBoolean     ParamType = "boolean"
	PIP          ParamType = "ip"
	PSubnet      ParamType = "subnet"
	PInterface   ParamType = "interface"
	PFile        ParamType = "file"
	PDevice      ParamType = "device"
	PDeviceGroup ParamType = "device_group"
	PTimeout     ParamType = "timeout"
	PSecret      ParamType = "secret"
)

// Param describes one script input.
type Param struct {
	Name        string    `json:"name"`
	Type        ParamType `json:"type"`
	Required    bool      `json:"required,omitempty"`
	Default     any       `json:"default,omitempty"`
	Description string    `json:"description,omitempty"`
}

// Script is a library entry.
type Script struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Description string             `json:"description,omitempty"`
	Language    Language           `json:"language"`
	Body        string             `json:"body"`
	Params      []Param            `json:"params,omitempty"`
	Timeout     contracts.Duration `json:"timeout,omitempty"`
	Tags        []string           `json:"tags,omitempty"`
	CreatedAt   time.Time          `json:"created_at"`
	UpdatedAt   time.Time          `json:"updated_at"`
}

var (
	paramNameRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
	ifaceRe     = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,32}$`)
)

// Validate normalises and checks a script definition.
func (s *Script) Validate() error {
	s.Name = strings.TrimSpace(s.Name)
	if s.Name == "" || len(s.Name) > 128 {
		return fmt.Errorf("name required (max 128)")
	}
	switch s.Language {
	case LangShell, LangPython:
	default:
		return fmt.Errorf("language must be sh or python")
	}
	if s.Body == "" || len(s.Body) > MaxBodyBytes {
		return fmt.Errorf("body required (max %d bytes)", MaxBodyBytes)
	}
	if s.Timeout < 0 || time.Duration(s.Timeout) > MaxTimeout {
		return fmt.Errorf("timeout must be <= %s", MaxTimeout)
	}
	if s.Timeout == 0 {
		s.Timeout = contracts.Duration(DefaultTimeout)
	}
	if len(s.Params) > MaxParams {
		return fmt.Errorf("at most %d params", MaxParams)
	}
	seen := map[string]bool{}
	for _, p := range s.Params {
		if !paramNameRe.MatchString(p.Name) {
			return fmt.Errorf("invalid param name %q", p.Name)
		}
		k := EnvName(p.Name)
		if seen[k] {
			return fmt.Errorf("duplicate param %q", p.Name)
		}
		seen[k] = true
		if !knownType(p.Type) {
			return fmt.Errorf("param %s: unknown type %q", p.Name, p.Type)
		}
		if p.Default != nil {
			if _, err := coerce(p.Type, p.Default); err != nil {
				return fmt.Errorf("param %s default: %v", p.Name, err)
			}
		}
	}
	return nil
}

func knownType(t ParamType) bool {
	switch t {
	case PText, PInteger, PBoolean, PIP, PSubnet, PInterface, PFile, PDevice, PDeviceGroup, PTimeout, PSecret:
		return true
	}
	return false
}

// EnvName returns the CSD_PARAM_ suffix for a parameter name.
func EnvName(name string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(name) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// coerce validates v as type t and returns its typed JSON value.
func coerce(t ParamType, v any) (any, error) {
	str := func() (string, error) {
		switch x := v.(type) {
		case string:
			return x, nil
		case float64:
			return strconv.FormatFloat(x, 'f', -1, 64), nil
		case int:
			return strconv.Itoa(x), nil
		case bool:
			return strconv.FormatBool(x), nil
		}
		return "", fmt.Errorf("expected scalar value")
	}
	s, err := str()
	if err != nil {
		return nil, err
	}
	if len(s) > 64<<10 {
		return nil, fmt.Errorf("value too long")
	}
	switch t {
	case PText, PSecret:
		return s, nil
	case PDevice, PDeviceGroup:
		if s == "" {
			return nil, fmt.Errorf("id required")
		}
		return s, nil
	case PInteger:
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("expected integer")
		}
		return n, nil
	case PBoolean:
		b, err := strconv.ParseBool(s)
		if err != nil {
			return nil, fmt.Errorf("expected boolean")
		}
		return b, nil
	case PIP:
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("expected IP address")
		}
		return a.String(), nil
	case PSubnet:
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("expected subnet (CIDR)")
		}
		return p.String(), nil
	case PInterface:
		if !ifaceRe.MatchString(s) {
			return nil, fmt.Errorf("expected interface name")
		}
		return s, nil
	case PFile:
		c := path.Clean("/" + s)[1:]
		if s == "" || strings.HasPrefix(s, "/") || c != s || strings.HasPrefix(c, "..") {
			return nil, fmt.Errorf("expected relative file path within the file store")
		}
		return c, nil
	case PTimeout:
		d, err := time.ParseDuration(s)
		if err != nil || d < 0 {
			return nil, fmt.Errorf("expected duration")
		}
		return d.String(), nil
	}
	return nil, fmt.Errorf("unknown type %q", t)
}

// ResolveParams validates input against the schema, applies defaults and
// returns typed values. Unknown parameters are rejected.
func (s *Script) ResolveParams(in map[string]any) (map[string]any, error) {
	out := map[string]any{}
	known := map[string]bool{}
	for _, p := range s.Params {
		known[p.Name] = true
		v, ok := in[p.Name]
		if !ok || v == nil {
			if p.Default != nil {
				v = p.Default
			} else if p.Required {
				return nil, fmt.Errorf("param %s required", p.Name)
			} else {
				continue
			}
		}
		tv, err := coerce(p.Type, v)
		if err != nil {
			return nil, fmt.Errorf("param %s: %v", p.Name, err)
		}
		out[p.Name] = tv
	}
	for k := range in {
		if !known[k] {
			return nil, fmt.Errorf("unknown param %s", k)
		}
	}
	return out, nil
}

// ScriptStore persists the script library.
type ScriptStore interface {
	List(ctx context.Context) ([]Script, error)
	Get(ctx context.Context, id string) (Script, error)
	Put(ctx context.Context, s Script) error // create or replace by ID
	Delete(ctx context.Context, id string) error
}

// MemStore is a bounded in-memory ScriptStore.
type MemStore struct {
	mu sync.Mutex
	m  map[string]Script
}

// NewMemStore returns an empty store.
func NewMemStore() *MemStore { return &MemStore{m: map[string]Script{}} }

func (m *MemStore) List(context.Context) ([]Script, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Script, 0, len(m.m))
	for _, s := range m.m {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name+out[i].ID < out[j].Name+out[j].ID })
	return out, nil
}

func (m *MemStore) Get(_ context.Context, id string) (Script, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.m[id]
	if !ok {
		return Script{}, contracts.Errf(contracts.ErrNotFound, "script not found")
	}
	return s, nil
}

func (m *MemStore) Put(_ context.Context, s Script) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.m[s.ID]; !ok && len(m.m) >= MaxScripts {
		return contracts.Errf(contracts.ErrResourceLimit, "script library full")
	}
	m.m[s.ID] = s
	return nil
}

func (m *MemStore) Delete(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.m[id]; !ok {
		return contracts.Errf(contracts.ErrNotFound, "script not found")
	}
	delete(m.m, id)
	return nil
}
