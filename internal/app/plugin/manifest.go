// Package plugin implements the consoleserver WebAssembly plugin framework
// (§73–75): manifests and permissions, a wazero-based sandboxed runtime, the
// guest/host ABI, extension-point adapters, the install/update lifecycle and
// the /api/v1/plugins REST API. See ABI.md in this directory.
package plugin

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// ManifestFile is the manifest file name at the root of a plugin package.
const ManifestFile = "plugin.yaml"

// APIVersion is the plugin ABI version implemented by this host.
const APIVersion = 1

// ExtensionPoint names a host integration point a plugin implements (§73).
type ExtensionPoint string

const (
	EPFingerprinter ExtensionPoint = "fingerprinter"
	EPHighlighter   ExtensionPoint = "highlighter"
	EPCLILibrary    ExtensionPoint = "cli_library"
	EPConfigCapture ExtensionPoint = "config_capture"
	EPConfigDeploy  ExtensionPoint = "config_deploy"
	EPConsoleToPCAP ExtensionPoint = "console_to_pcap"
	EPEventParser   ExtensionPoint = "event_parser"
	EPMacroStep     ExtensionPoint = "macro_step"
	EPWorkflowStep  ExtensionPoint = "workflow_step"
	EPRiskRules     ExtensionPoint = "risk_rules"
	EPMCPTools      ExtensionPoint = "mcp_tools"
)

var knownExtensionPoints = map[ExtensionPoint]bool{
	EPFingerprinter: true, EPHighlighter: true, EPCLILibrary: true, EPConfigCapture: true,
	EPConfigDeploy: true, EPConsoleToPCAP: true, EPEventParser: true, EPMacroStep: true,
	EPWorkflowStep: true, EPRiskRules: true, EPMCPTools: true,
}

// FSMode is the access mode of a filesystem grant.
type FSMode string

const (
	FSReadOnly  FSMode = "ro"
	FSReadWrite FSMode = "rw"
)

// FSGrant grants access to a directory below the host's plugin file root.
// Path is relative to that root (e.g. "configs"), never absolute.
type FSGrant struct {
	Path string `yaml:"path" json:"path"`
	Mode FSMode `yaml:"mode" json:"mode"`
}

// SecretsGrant grants use of named vault secrets. Plaintext is only
// readable by the guest when Read is true; otherwise only opaque handles.
type SecretsGrant struct {
	Names []string `yaml:"names" json:"names"`
	Read  bool     `yaml:"read,omitempty" json:"read,omitempty"`
}

// HTTPGrant allowlists outbound HTTP(S) destinations as "host" or "host:port".
type HTTPGrant struct {
	Hosts []string `yaml:"hosts" json:"hosts"`
}

// Capabilities are the privileges a plugin requests (§74). The zero value
// grants nothing beyond logging, events, its own data files and KV store.
type Capabilities struct {
	SerialRead   bool          `yaml:"serial.read,omitempty" json:"serial.read,omitempty"`
	SerialWrite  bool          `yaml:"serial.write,omitempty" json:"serial.write,omitempty"`
	Shell        bool          `yaml:"shell,omitempty" json:"shell,omitempty"`
	NetworkTools bool          `yaml:"network.tools,omitempty" json:"network.tools,omitempty"`
	NetworkRaw   bool          `yaml:"network.raw,omitempty" json:"network.raw,omitempty"`
	Filesystem   []FSGrant     `yaml:"filesystem,omitempty" json:"filesystem,omitempty"`
	Secrets      *SecretsGrant `yaml:"secrets,omitempty" json:"secrets,omitempty"`
	MCPExpose    bool          `yaml:"mcp.expose,omitempty" json:"mcp.expose,omitempty"`
	HTTPOutbound *HTTPGrant    `yaml:"http.outbound,omitempty" json:"http.outbound,omitempty"`
}

// Limits are the resource limits of a plugin (§75). Zero values take defaults.
type Limits struct {
	MemoryPages    uint32             `yaml:"memory_pages,omitempty" json:"memory_pages"` // 64 KiB pages
	CallTimeout    contracts.Duration `yaml:"call_timeout,omitempty" json:"call_timeout"`
	MaxInstances   int                `yaml:"max_instances,omitempty" json:"max_instances"`
	HostCallBudget int                `yaml:"host_call_budget,omitempty" json:"host_call_budget"` // csd.* calls per invocation
	KVQuotaBytes   int                `yaml:"kv_quota_bytes,omitempty" json:"kv_quota_bytes"`
}

// Defaults and hard ceilings for Limits. Ceilings protect the Pi 3 budget.
const (
	DefaultMemoryPages    = 512 // 32 MiB
	MaxMemoryPages        = 2048
	DefaultCallTimeout    = 2 * time.Second
	MaxCallTimeout        = 60 * time.Second
	DefaultMaxInstances   = 1
	MaxMaxInstances       = 4
	DefaultHostCallBudget = 256
	MaxHostCallBudget     = 10000
	DefaultKVQuota        = 64 << 10
	MaxKVQuota            = 4 << 20
)

// Manifest is the parsed plugin.yaml.
type Manifest struct {
	ID              string           `yaml:"id" json:"id"`
	Name            string           `yaml:"name" json:"name"`
	Version         string           `yaml:"version" json:"version"`
	APIVersion      int              `yaml:"api_version" json:"api_version"`
	Author          string           `yaml:"author,omitempty" json:"author,omitempty"`
	Description     string           `yaml:"description,omitempty" json:"description,omitempty"`
	Entry           string           `yaml:"entry" json:"entry"`
	ExtensionPoints []ExtensionPoint `yaml:"extension_points" json:"extension_points"`
	Capabilities    Capabilities     `yaml:"capabilities" json:"capabilities"`
	Limits          Limits           `yaml:"limits,omitempty" json:"limits"`
	Data            []string         `yaml:"data,omitempty" json:"data,omitempty"`
}

// ParseManifest decodes and validates a manifest. Unknown keys are rejected
// so that a typo can never silently drop a capability restriction.
func ParseManifest(b []byte) (*Manifest, error) {
	if len(b) > 64<<10 {
		return nil, errors.New("manifest larger than 64 KiB")
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("parse %s: %w", ManifestFile, err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

var (
	reID      = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,62}[a-z0-9])?$`)
	reSemver  = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	reSecret  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	reHostPat = regexp.MustCompile(`^(\*\.)?[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$`)
)

// ValidationError lists every problem found in a manifest.
type ValidationError struct{ Problems []string }

func (e *ValidationError) Error() string {
	return "invalid plugin manifest: " + strings.Join(e.Problems, "; ")
}

// Validate checks the manifest and fills in default limits.
func (m *Manifest) Validate() error {
	var p []string
	add := func(f string, a ...any) { p = append(p, fmt.Sprintf(f, a...)) }

	if !reID.MatchString(m.ID) {
		add("id %q must be 1-64 chars of [a-z0-9.-], e.g. com.example.my-plugin", m.ID)
	}
	if strings.TrimSpace(m.Name) == "" || len(m.Name) > 128 {
		add("name is required (max 128 chars)")
	}
	if !reSemver.MatchString(m.Version) {
		add("version %q is not semver (MAJOR.MINOR.PATCH)", m.Version)
	}
	if m.APIVersion != APIVersion {
		add("api_version %d not supported (host supports %d)", m.APIVersion, APIVersion)
	}
	if len(m.Description) > 2048 || len(m.Author) > 256 {
		add("author/description too long")
	}
	if err := checkRelPath(m.Entry); err != nil {
		add("entry: %v", err)
	} else if !strings.HasSuffix(m.Entry, ".wasm") {
		add("entry %q must be a .wasm file", m.Entry)
	}
	if len(m.ExtensionPoints) == 0 {
		add("at least one extension_point is required")
	}
	seen := map[ExtensionPoint]bool{}
	for _, ep := range m.ExtensionPoints {
		if !knownExtensionPoints[ep] {
			add("unknown extension point %q", ep)
		}
		if seen[ep] {
			add("duplicate extension point %q", ep)
		}
		seen[ep] = true
	}
	if seen[EPMCPTools] && !m.Capabilities.MCPExpose {
		add("extension point mcp_tools requires capability mcp.expose")
	}
	if m.Capabilities.MCPExpose && !seen[EPMCPTools] {
		add("capability mcp.expose requires extension point mcp_tools")
	}
	if len(m.Capabilities.Filesystem) > 16 {
		add("at most 16 filesystem grants")
	}
	for i, g := range m.Capabilities.Filesystem {
		if err := checkRelPath(g.Path); err != nil {
			add("filesystem[%d].path: %v", i, err)
		}
		if g.Mode != FSReadOnly && g.Mode != FSReadWrite {
			add("filesystem[%d].mode must be ro or rw", i)
		}
	}
	if s := m.Capabilities.Secrets; s != nil {
		if len(s.Names) == 0 || len(s.Names) > 32 {
			add("secrets.names must list 1-32 secret names")
		}
		for _, n := range s.Names {
			if !reSecret.MatchString(n) {
				add("secrets.names: invalid name %q", n)
			}
		}
	}
	if h := m.Capabilities.HTTPOutbound; h != nil {
		if len(h.Hosts) == 0 || len(h.Hosts) > 32 {
			add("http.outbound.hosts must list 1-32 hosts")
		}
		for _, host := range h.Hosts {
			if !reHostPat.MatchString(host) || host == "*" {
				add("http.outbound.hosts: invalid host %q (host or host:port, optional *. prefix)", host)
			} else if i := strings.LastIndexByte(host, ':'); i > 0 {
				if port, _ := strconv.Atoi(host[i+1:]); port < 1 || port > 65535 {
					add("http.outbound.hosts: invalid port in %q", host)
				}
			}
		}
	}
	if len(m.Data) > 64 {
		add("at most 64 data files")
	}
	for i, d := range m.Data {
		if err := checkRelPath(d); err != nil {
			add("data[%d]: %v", i, err)
		}
		if d == ManifestFile || d == SignatureFile {
			add("data[%d]: %q is reserved", i, d)
		}
	}

	l := &m.Limits
	if l.MemoryPages == 0 {
		l.MemoryPages = DefaultMemoryPages
	}
	if l.MemoryPages > MaxMemoryPages {
		add("limits.memory_pages %d exceeds maximum %d", l.MemoryPages, MaxMemoryPages)
	}
	if l.CallTimeout == 0 {
		l.CallTimeout = contracts.Duration(DefaultCallTimeout)
	}
	if l.CallTimeout < 0 || time.Duration(l.CallTimeout) > MaxCallTimeout {
		add("limits.call_timeout must be in (0, %s]", MaxCallTimeout)
	}
	if l.MaxInstances == 0 {
		l.MaxInstances = DefaultMaxInstances
	}
	if l.MaxInstances < 0 || l.MaxInstances > MaxMaxInstances {
		add("limits.max_instances must be 1-%d", MaxMaxInstances)
	}
	if l.HostCallBudget == 0 {
		l.HostCallBudget = DefaultHostCallBudget
	}
	if l.HostCallBudget < 0 || l.HostCallBudget > MaxHostCallBudget {
		add("limits.host_call_budget must be 1-%d", MaxHostCallBudget)
	}
	if l.KVQuotaBytes == 0 {
		l.KVQuotaBytes = DefaultKVQuota
	}
	if l.KVQuotaBytes < 0 || l.KVQuotaBytes > MaxKVQuota {
		add("limits.kv_quota_bytes must be 1-%d", MaxKVQuota)
	}
	if len(p) > 0 {
		return &ValidationError{Problems: p}
	}
	return nil
}

// Has reports whether the manifest declares extension point ep.
func (m *Manifest) Has(ep ExtensionPoint) bool {
	for _, e := range m.ExtensionPoints {
		if e == ep {
			return true
		}
	}
	return false
}

// checkRelPath validates a slash-separated relative path inside a package.
func checkRelPath(p string) error {
	switch {
	case p == "":
		return errors.New("empty path")
	case len(p) > 256:
		return errors.New("path too long")
	case strings.HasPrefix(p, "/") || strings.Contains(p, "\\") || strings.ContainsRune(p, 0):
		return fmt.Errorf("%q must be a relative slash path", p)
	case path.Clean(p) != p || p == "." || p == ".." || strings.HasPrefix(p, "../"):
		return fmt.Errorf("%q must be clean and stay inside the package", p)
	}
	return nil
}

// ---- permission summary (§74) ----------------------------------------------

// Risk classifies a permission for display.
type Risk string

const (
	RiskLow    Risk = "low"
	RiskMedium Risk = "medium"
	RiskHigh   Risk = "high"
)

// Permission is one human-readable line of a permission summary.
type Permission struct {
	Capability string `json:"capability"`
	Risk       Risk   `json:"risk"`
	Text       string `json:"text"`
}

// PermissionSummary is what the UI shows before installation/approval.
type PermissionSummary struct {
	PluginID    string       `json:"plugin_id"`
	Version     string       `json:"version"`
	Permissions []Permission `json:"permissions"`
	Limits      []string     `json:"limits"`
	Warnings    []string     `json:"warnings,omitempty"`
	MaxRisk     Risk         `json:"max_risk"`
	Text        string       `json:"text"` // multi-line rendering of the above
}

// Summary renders the requested capabilities as human-readable permissions.
func (m *Manifest) Summary() PermissionSummary {
	c := m.Capabilities
	var ps []Permission
	add := func(capName string, r Risk, f string, a ...any) {
		ps = append(ps, Permission{Capability: capName, Risk: r, Text: fmt.Sprintf(f, a...)})
	}
	if c.SerialRead {
		add("serial.read", RiskMedium, "Read console output of sessions it is invoked for (may include sensitive device output)")
	}
	if c.SerialWrite {
		add("serial.write", RiskHigh, "Send input to device consoles it is invoked for (subject to risk rules and approvals)")
	}
	if c.Shell {
		add("shell", RiskHigh, "Run commands in a local shell on the console server")
	}
	if c.NetworkTools {
		add("network.tools", RiskMedium, "Use network diagnostic tools (ping, traceroute, ...) via the host agent")
	}
	if c.NetworkRaw {
		add("network.raw", RiskHigh, "Send and receive raw network packets on host interfaces")
	}
	for _, g := range c.Filesystem {
		if g.Mode == FSReadWrite {
			add("filesystem", RiskHigh, "Read and write files in %q", g.Path)
		} else {
			add("filesystem", RiskMedium, "Read files in %q", g.Path)
		}
	}
	if s := c.Secrets; s != nil {
		names := append([]string(nil), s.Names...)
		sort.Strings(names)
		if s.Read {
			add("secrets", RiskHigh, "Read the plaintext of secrets: %s", strings.Join(names, ", "))
		} else {
			add("secrets", RiskMedium, "Use secrets without seeing their value (opaque handles): %s", strings.Join(names, ", "))
		}
	}
	if c.MCPExpose {
		add("mcp.expose", RiskMedium, "Expose tools to MCP clients (AI agents)")
	}
	if h := c.HTTPOutbound; h != nil {
		add("http.outbound", RiskMedium, "Make HTTP(S) requests to: %s", strings.Join(h.Hosts, ", "))
	}
	if len(ps) == 0 {
		add("none", RiskLow, "No special permissions: only computes on data the host passes to it")
	}
	maxRisk := RiskLow
	for _, p := range ps {
		if p.Risk == RiskHigh || (p.Risk == RiskMedium && maxRisk == RiskLow) {
			maxRisk = p.Risk
		}
	}
	l := m.Limits
	limits := []string{
		fmt.Sprintf("Memory: up to %d MiB per instance", int(l.MemoryPages)*64/1024),
		fmt.Sprintf("Time: %s per call", time.Duration(l.CallTimeout)),
		fmt.Sprintf("Instances: up to %d", l.MaxInstances),
		fmt.Sprintf("Host calls: up to %d per call", l.HostCallBudget),
		fmt.Sprintf("Storage: %d KiB key-value quota", l.KVQuotaBytes/1024),
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s (%s) requests:\n", m.Name, m.Version, m.ID)
	for _, p := range ps {
		fmt.Fprintf(&b, "  [%s] %s\n", p.Risk, p.Text)
	}
	b.WriteString("Limits:\n")
	for _, s := range limits {
		fmt.Fprintf(&b, "  %s\n", s)
	}
	return PermissionSummary{PluginID: m.ID, Version: m.Version, Permissions: ps, Limits: limits, MaxRisk: maxRisk, Text: b.String()}
}

// Escalates reports the capabilities in next that are not covered by prev.
// An empty result means next needs no re-approval.
func Escalates(prev, next Capabilities) []string {
	var out []string
	b := func(name string, p, n bool) {
		if n && !p {
			out = append(out, name)
		}
	}
	b("serial.read", prev.SerialRead, next.SerialRead)
	b("serial.write", prev.SerialWrite, next.SerialWrite)
	b("shell", prev.Shell, next.Shell)
	b("network.tools", prev.NetworkTools, next.NetworkTools)
	b("network.raw", prev.NetworkRaw, next.NetworkRaw)
	b("mcp.expose", prev.MCPExpose, next.MCPExpose)
	for _, g := range next.Filesystem {
		ok := false
		for _, pg := range prev.Filesystem {
			if fsCovers(pg, g) {
				ok = true
				break
			}
		}
		if !ok {
			out = append(out, fmt.Sprintf("filesystem:%s:%s", g.Path, g.Mode))
		}
	}
	if s := next.Secrets; s != nil {
		have := map[string]bool{}
		prevRead := false
		if prev.Secrets != nil {
			prevRead = prev.Secrets.Read
			for _, n := range prev.Secrets.Names {
				have[n] = true
			}
		}
		for _, n := range s.Names {
			if !have[n] {
				out = append(out, "secrets:"+n)
			}
		}
		if s.Read && !prevRead {
			out = append(out, "secrets.read")
		}
	}
	if h := next.HTTPOutbound; h != nil {
		have := map[string]bool{}
		if prev.HTTPOutbound != nil {
			for _, x := range prev.HTTPOutbound.Hosts {
				have[strings.ToLower(x)] = true
			}
		}
		for _, x := range h.Hosts {
			if !have[strings.ToLower(x)] {
				out = append(out, "http.outbound:"+x)
			}
		}
	}
	return out
}

// fsCovers reports whether grant a includes grant b.
func fsCovers(a, b FSGrant) bool {
	if b.Mode == FSReadWrite && a.Mode != FSReadWrite {
		return false
	}
	return a.Path == b.Path || strings.HasPrefix(b.Path, a.Path+"/")
}
