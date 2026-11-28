// Package vendor implements the data-driven vendor/profile service (§22–25,
// §43, §62–63, §73): it loads YAML vendor profiles (built-in via go:embed plus
// runtime overrides), validates them against JSON Schema, and offers
// fingerprinting, offline CLI search, autocomplete, highlight rules, default
// risk/redaction rules and config capture/deploy procedures.
//
// A Registry is immutable after Load and safe for concurrent use. Use Store to
// swap registries atomically on reload.
package vendor

import "regexp"

// File names inside a vendor directory.
const (
	FileProfile   = "profile.yaml"
	FileCLI       = "cli-library.yaml"
	FileRisk      = "risk.yaml"
	FileHighlight = "highlight.yaml"
	FileCapture   = "capture.yaml"
	FileManifest  = "manifest.yaml"
	FileCommon    = "common.yaml"
	FileSignature = "manifest.sig"
)

// Fingerprint field names usable as named regex captures and in `set`.
const (
	FieldHostname = "hostname"
	FieldModel    = "model"
	FieldSerial   = "serial"
	FieldVersion  = "version"
	FieldHARole   = "ha_role"
	FieldPlatform = "platform"
)

// fieldNames lists the inventory fields a rule may yield (platform is handled separately).
var fieldNames = [...]string{FieldHostname, FieldModel, FieldSerial, FieldVersion, FieldHARole}

func fieldIndex(name string) int {
	for i, f := range fieldNames {
		if f == name {
			return i
		}
	}
	return -1
}

// Profile is one vendor's complete definition.
type Profile struct {
	ID          string          `yaml:"id" json:"id"`
	Name        string          `yaml:"name" json:"name"`
	Description string          `yaml:"description,omitempty" json:"description,omitempty"`
	Aliases     []string        `yaml:"aliases,omitempty" json:"aliases,omitempty"`
	Platforms   []Platform      `yaml:"platforms" json:"platforms"`
	Fingerprint FingerprintSpec `yaml:"fingerprint" json:"fingerprint"`
	// LineErase is how to erase the text on the device's input line (risk
	// Cancel / Clear line): del, bs, ctrl-u, del+ctrl-u or bs+ctrl-u
	// (risk.Erase*). Empty = risk.DefaultLineErase (del+ctrl-u), which also
	// works on prompts that ignore ^U.
	LineErase string `yaml:"line_erase,omitempty" json:"line_erase,omitempty"`

	CLI       CLILibrary    `yaml:"-" json:"-"`
	Risk      RiskSpec      `yaml:"-" json:"-"`
	Highlight HighlightSpec `yaml:"-" json:"-"`
	Capture   CaptureSpec   `yaml:"-" json:"-"`

	// Origin is "builtin" or "override".
	Origin string `yaml:"-" json:"origin"`
}

// Platform is a product/OS family within a vendor.
type Platform struct {
	ID          string `yaml:"id" json:"id"`
	Name        string `yaml:"name" json:"name"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
}

// HasPlatform reports whether id is a platform of p.
func (p *Profile) HasPlatform(id string) bool {
	for _, pl := range p.Platforms {
		if pl.ID == id {
			return true
		}
	}
	return false
}

// FingerprintSpec holds the detection rules of a vendor.
type FingerprintSpec struct {
	// Prompts are matched against every completed line and the unterminated tail.
	Prompts []MatchRule `yaml:"prompts,omitempty" json:"prompts,omitempty"`
	// Banners and Rules are matched against completed lines.
	Banners []MatchRule `yaml:"banners,omitempty" json:"banners,omitempty"`
	Rules   []MatchRule `yaml:"rules,omitempty" json:"rules,omitempty"`
	Probes  []Probe     `yaml:"probes,omitempty" json:"probes,omitempty"`
}

// MatchRule is a regex over one line of output. Named captures among
// hostname, model, serial, version, ha_role, platform yield inventory values.
type MatchRule struct {
	ID         string `yaml:"id" json:"id"`
	Pattern    string `yaml:"pattern" json:"pattern"`
	IgnoreCase bool   `yaml:"ignore_case,omitempty" json:"ignore_case,omitempty"`
	// Platform attributes evidence of this rule to a platform.
	Platform string `yaml:"platform,omitempty" json:"platform,omitempty"`
	// Weight 1..100: strength of captured/set field values, and (unless
	// Evidence is set) of vendor/platform evidence.
	Weight int `yaml:"weight" json:"weight"`
	// Evidence 0..100 overrides Weight for vendor/platform scoring. Use 0 for
	// generic lines ("Hostname: x") that only yield fields once the vendor is known.
	Evidence *int `yaml:"evidence,omitempty" json:"evidence,omitempty"`
	// Set assigns static field values when the rule matches.
	Set map[string]string `yaml:"set,omitempty" json:"set,omitempty"`
	// Map normalizes captured values per field (case-insensitive key match).
	Map map[string]map[string]string `yaml:"map,omitempty" json:"map,omitempty"`

	re *regexp.Regexp
}

// ProbeKind distinguishes harmless probes from command probes.
type ProbeKind string

const (
	// ProbePassive sends nothing that changes or queries device state
	// (e.g. a bare CR to elicit a prompt).
	ProbePassive ProbeKind = "passive"
	// ProbeActive sends a read-only command; only used when explicitly opted in.
	ProbeActive ProbeKind = "active"
)

// Probe is input that can be sent to elicit fingerprintable output.
type Probe struct {
	ID          string    `yaml:"id" json:"id"`
	Command     string    `yaml:"command" json:"command"`
	Kind        ProbeKind `yaml:"kind" json:"kind"`
	Platforms   []string  `yaml:"platforms,omitempty" json:"platforms,omitempty"`
	Description string    `yaml:"description,omitempty" json:"description,omitempty"`
}

// CLILibrary is the offline command library of a vendor.
type CLILibrary struct {
	// Synonyms maps a phrase to equivalent phrases for search expansion.
	Synonyms map[string][]string `yaml:"synonyms,omitempty" json:"synonyms,omitempty"`
	Commands []Command           `yaml:"commands" json:"commands"`
}

// Command modes and risk levels.
const (
	ModeExec   = "exec"
	ModeConfig = "config"

	RiskLow      = "low"
	RiskMedium   = "medium"
	RiskHigh     = "high"
	RiskCritical = "critical"
)

// Command is one library entry. Template uses {param} placeholders.
type Command struct {
	ID          string   `yaml:"id,omitempty" json:"id"`
	Template    string   `yaml:"template" json:"template"`
	Description string   `yaml:"description" json:"description"`
	Tags        []string `yaml:"tags,omitempty" json:"tags,omitempty"`
	Keywords    []string `yaml:"keywords,omitempty" json:"keywords,omitempty"`
	Mode        string   `yaml:"mode,omitempty" json:"mode"`
	Risk        string   `yaml:"risk,omitempty" json:"risk"`
	Platforms   []string `yaml:"platforms,omitempty" json:"platforms,omitempty"`
}

// AppliesTo reports whether c is valid on platform ("" = any).
func (c *Command) AppliesTo(platform string) bool {
	return platform == "" || len(c.Platforms) == 0 || contains(c.Platforms, platform)
}

// RiskSpec holds default risk and redaction rules of a vendor.
type RiskSpec struct {
	Risk      []RiskDef      `yaml:"risk,omitempty" json:"risk,omitempty"`
	Redaction []RedactionDef `yaml:"redaction,omitempty" json:"redaction,omitempty"`
}

// RiskDef is a vendor default risk rule with self-test examples.
type RiskDef struct {
	ID        string   `yaml:"id" json:"id"`
	Name      string   `yaml:"name" json:"name"`
	Pattern   string   `yaml:"pattern" json:"pattern"`
	Action    string   `yaml:"action,omitempty" json:"action,omitempty"` // block | confirm | approval | allow (default approval)
	Platforms []string `yaml:"platforms,omitempty" json:"platforms,omitempty"`
	Enabled   *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Consequence is shown in confirmation prompts ("erases the startup
	// configuration"); Critical requires the device name (or RUN) to be
	// typed to confirm.
	Consequence string   `yaml:"consequence,omitempty" json:"consequence,omitempty"`
	Critical    bool     `yaml:"critical,omitempty" json:"critical,omitempty"`
	Match       []string `yaml:"match,omitempty" json:"match,omitempty"`
	NoMatch     []string `yaml:"nomatch,omitempty" json:"nomatch,omitempty"`
}

// RedactionDef is a vendor default redaction rule with self-test examples.
// Capture group 1 (if any) is the secret.
type RedactionDef struct {
	ID      string   `yaml:"id" json:"id"`
	Name    string   `yaml:"name" json:"name"`
	Pattern string   `yaml:"pattern" json:"pattern"`
	Enabled *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Match   []string `yaml:"match,omitempty" json:"match,omitempty"`
	NoMatch []string `yaml:"nomatch,omitempty" json:"nomatch,omitempty"`
}

// HighlightSpec holds terminal highlight rules.
type HighlightSpec struct {
	Rules []HighlightRule `yaml:"rules" json:"rules"`
}

// Highlight token classes.
var highlightClasses = []string{
	"prompt", "error", "warning", "interface", "ip", "mac", "keyword", "success", "comment", "string", "number",
	"section", "key", "range", "cidr", "ipv6", "enabled", "disabled",
}

// HighlightRule is a JS-portable regex with separate flags ("i" only).
// Group, when > 0, restricts the coloured span to that capture group so a
// rule can match context (a "set " verb, a prompt, a separator) without
// colouring it; the rest of the match is left to other rules.
type HighlightRule struct {
	Class   string `yaml:"class" json:"class"`
	Pattern string `yaml:"pattern" json:"pattern"`
	Flags   string `yaml:"flags,omitempty" json:"flags,omitempty"`
	Group   int    `yaml:"group,omitempty" json:"group,omitempty"`
}

// CaptureSpec holds the config capture/deploy procedures of a vendor.
type CaptureSpec struct {
	Procedures []CaptureProcedure `yaml:"procedures" json:"procedures"`
}

// CaptureProcedure describes how to capture and deploy configuration.
type CaptureProcedure struct {
	ID        string   `yaml:"id" json:"id"`
	Platforms []string `yaml:"platforms,omitempty" json:"platforms,omitempty"`
	// Prompt detects that the device is ready for the next command.
	Prompt string `yaml:"prompt" json:"prompt"`
	// PagingDisable commands run before capture (and before deploy).
	PagingDisable []string `yaml:"paging_disable,omitempty" json:"paging_disable,omitempty"`
	// PagingRestore commands run afterwards (optional).
	PagingRestore  []string `yaml:"paging_restore,omitempty" json:"paging_restore,omitempty"`
	CaptureCommand string   `yaml:"capture_command" json:"capture_command"`
	// StartMarker / EndMarker are regexes delimiting the config (inclusive start, exclusive end
	// unless the marker is part of the config, see IncludeMarkers).
	StartMarker    string   `yaml:"start_marker,omitempty" json:"start_marker,omitempty"`
	EndMarker      string   `yaml:"end_marker,omitempty" json:"end_marker,omitempty"`
	IncludeMarkers bool     `yaml:"include_markers,omitempty" json:"include_markers,omitempty"`
	Strip          []string `yaml:"strip,omitempty" json:"strip,omitempty"`
	FileExtension  string   `yaml:"file_extension,omitempty" json:"file_extension,omitempty"`
	Deploy         Deploy   `yaml:"deploy" json:"deploy"`

	startRe, endRe *regexp.Regexp
	stripRe        []*regexp.Regexp
}

// Deploy strategies.
const (
	DeployPasteConfig = "paste-config-mode" // enter config mode, paste lines, exit
	DeployPaste       = "paste"             // paste lines as-is (config is self-contained, e.g. FortiOS)
	DeployCommit      = "commit"            // candidate config + commit (Junos, PAN-OS)
)

// Deploy describes how to apply a configuration.
type Deploy struct {
	Strategy string `yaml:"strategy" json:"strategy"`
	// Mode is merge or replace.
	Mode         string   `yaml:"mode,omitempty" json:"mode,omitempty"`
	Enter        []string `yaml:"enter,omitempty" json:"enter,omitempty"`
	Load         []string `yaml:"load,omitempty" json:"load,omitempty"` // e.g. "load merge terminal"
	LoadEnd      []string `yaml:"load_end,omitempty" json:"load_end,omitempty"`
	Validate     []string `yaml:"validate,omitempty" json:"validate,omitempty"` // e.g. "commit check"
	Commit       []string `yaml:"commit,omitempty" json:"commit,omitempty"`
	Exit         []string `yaml:"exit,omitempty" json:"exit,omitempty"`
	Save         []string `yaml:"save,omitempty" json:"save,omitempty"`
	Rollback     []string `yaml:"rollback,omitempty" json:"rollback,omitempty"`
	LineDelayMS  int      `yaml:"line_delay_ms,omitempty" json:"line_delay_ms,omitempty"`
	ConfigPrompt string   `yaml:"config_prompt,omitempty" json:"config_prompt,omitempty"`
	// ErrorPatterns detect a rejected line; VerifyPrompts confirm a successful step.
	ErrorPatterns []string `yaml:"error_patterns,omitempty" json:"error_patterns,omitempty"`
	VerifyPrompts []string `yaml:"verify_prompts,omitempty" json:"verify_prompts,omitempty"`
	// Confirm answers interactive confirmations (regex → reply).
	Confirm map[string]string `yaml:"confirm,omitempty" json:"confirm,omitempty"`
}

// Common is the cross-vendor data file.
type Common struct {
	Synonyms  map[string][]string `yaml:"synonyms,omitempty"`
	Highlight HighlightSpec       `yaml:"highlight"`
	// Risk are global default risk rules (ids "global.<id>", scope global):
	// defence in depth for unmistakable destructive commands on any vendor.
	Risk []RiskDef `yaml:"risk,omitempty"`
}

// Manifest versions a profile set. Update bundles list sha256 per file and are
// signed (manifest.sig = base64 ed25519 signature over manifest.yaml).
type Manifest struct {
	SchemaVersion int               `yaml:"schema_version" json:"schema_version"`
	Version       string            `yaml:"version" json:"version"`
	Description   string            `yaml:"description,omitempty" json:"description,omitempty"`
	Files         map[string]string `yaml:"files,omitempty" json:"files,omitempty"`
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
