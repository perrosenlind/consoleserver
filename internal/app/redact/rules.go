package redact

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// DefaultReplacement is the mask written in place of secrets.
const DefaultReplacement = "«redacted»"

// Target selects which scoped rules apply: global rules always apply,
// "vendor:<id>" when Vendor matches (case-insensitive) and "profile:<id>"
// when Profile matches.
type Target struct {
	Vendor  string
	Profile string
}

// scopeKind is the parsed kind of a RedactionRule scope.
type scopeKind uint8

const (
	scopeGlobal scopeKind = iota
	scopeVendor
	scopeProfile
)

type scope struct {
	kind scopeKind
	id   string
}

// parseScope parses "global" | "" | "vendor:<id>" | "profile:<id>".
func parseScope(s string) (scope, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "global") {
		return scope{kind: scopeGlobal}, nil
	}
	k, id, ok := strings.Cut(s, ":")
	if !ok || id == "" {
		return scope{}, fmt.Errorf("redact: invalid scope %q", s)
	}
	switch strings.ToLower(k) {
	case "vendor":
		return scope{kind: scopeVendor, id: strings.ToLower(id)}, nil
	case "profile":
		return scope{kind: scopeProfile, id: id}, nil
	}
	return scope{}, fmt.Errorf("redact: invalid scope kind %q", k)
}

func (sc scope) applies(t Target) bool {
	switch sc.kind {
	case scopeGlobal:
		return true
	case scopeVendor:
		return t.Vendor != "" && strings.EqualFold(sc.id, t.Vendor)
	case scopeProfile:
		return t.Profile != "" && sc.id == t.Profile
	}
	return false
}

// rule is one compiled redaction rule.
type rule struct {
	id    string
	re    *regexp.Regexp
	group bool // mask capture group 1 instead of the whole match
	scope scope
	// Prefilter (built-in rules only): the rule can only match on a line
	// whose ASCII-lowercased text contains one of needles. A rule without
	// needles always runs on the whole input.
	needles   []string
	lineLocal bool // matches never span '\n'
}

// builtinPrefilter maps built-in rule ids to their prefilter needles. All
// built-ins except PEM are line-local.
var builtinPrefilter = map[string][]string{
	"builtin.keyword":      secretKeywords,
	"builtin.keyword-tab":  {"\t"},
	"builtin.json":         {`"`},
	"builtin.bearer":       {"bearer"},
	"builtin.basic-auth":   {"authorization"},
	"builtin.aws-key-id":   {"akia", "asia", "agpa", "aida", "aroa", "anpa", "anva", "aipa"},
	"builtin.aws-secret":   {"secret"},
	"builtin.pem":          {"private key-----"},
	"builtin.url-userinfo": {"://"},
	"builtin.plaintext":    {"plain", "clear"},
	"builtin.snmpv3-auth":  {"auth"},
	"builtin.snmpv3-priv":  {"priv"},
}

// Options configures a RuleSet.
type Options struct {
	// Replacement replaces every masked span; "" means DefaultReplacement.
	Replacement string
	// NoDefaults disables the built-in DefaultRules.
	NoDefaults bool
	// PromptPatterns override DefaultPromptPatterns (password prompts that
	// cause the next TX line to be masked). nil = defaults.
	PromptPatterns []string
}

// RuleSet is an immutable compiled set of redaction rules. Safe for
// concurrent use.
type RuleSet struct {
	rules   []rule
	repl    []byte
	prompts []*regexp.Regexp
	pemBeg  *regexp.Regexp
	pemEnd  *regexp.Regexp
}

// Keywords whose following token is a secret (`kw value`, `kw=value`,
// `kw: value`). A keyword may carry word prefixes joined by '-' or '_'
// (auth-password, wpa_passphrase, enable_secret).
var secretKeywords = []string{
	"password", "passwd", "passphrase", "pass", "pwd", "secret", "psksecret",
	"psk", "pre-shared-key", "preshared-key", "key", "key-string",
	"community", "token", "api-key", "apikey", "private-key", "credential",
	"credentials", "passcode", "pin",
}

// Optional qualifiers between keyword and value: Cisco types (0/5/7/8/9),
// FortiGate ENC, Huawei cipher/irreversible-cipher, Junos ascii-text, ...
const qualifiers = `(?:\d{1,2}|enc|encrypted|hashed|hash|cipher|irreversible-cipher|simple|plain|plaintext|cleartext|unencrypted|ascii-text|ascii|hexadecimal|hex|md5|sha\d*)`

// value matches a quoted string or a bare token.
const value = `("(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*'|[^\s"'][^\s]*)`

// tabPrefixKeywords are the keywords whose TAB-completed abbreviations are
// treated as secret keywords ("set passw<TAB>hunter2").
var tabPrefixKeywords = []string{
	"password", "passwd", "passphrase", "secret", "psksecret", "community",
	"pre-shared-key", "key-string", "authentication-key", "private-key",
}

// DefaultRules are the built-in redaction rules (all global).
func DefaultRules() []contracts.RedactionRule {
	kw := strings.Join(secretKeywords, "|")
	rules := []contracts.RedactionRule{
		{ID: "builtin.keyword", Name: "secret keyword value",
			Pattern: `(?i)(?:\b|_)(?:` + kw + `)\b(?:[\t ]+|[\t ]*[=:][\t ]*)(?:` + qualifiers + `[\t ]+){0,2}` + value},
		{ID: "builtin.keyword-tab", Name: "TAB-completed secret keyword",
			Pattern: `(?i)\b(?:` + tabPrefixes() + `)\t[\t ]*(?:` + qualifiers + `[\t ]+){0,2}` + value},
		{ID: "builtin.json", Name: "JSON secret field",
			Pattern: `(?i)"(?:[a-z0-9]+[_-]?)*(?:password|passwd|secret|token|api_?key|apikey|psk|passphrase|private_?key)"\s*:\s*"((?:[^"\\]|\\.)*)"`},
		{ID: "builtin.bearer", Name: "Bearer token",
			Pattern: `(?i)\bbearer[\t ]+([A-Za-z0-9\-._~+/]+=*)`},
		{ID: "builtin.basic-auth", Name: "HTTP basic credentials",
			Pattern: `(?i)\bauthorization:[\t ]*basic[\t ]+([A-Za-z0-9+/]+=*)`},
		{ID: "builtin.aws-key-id", Name: "AWS access key id",
			Pattern: `\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16})\b`},
		{ID: "builtin.aws-secret", Name: "AWS secret access key",
			Pattern: `(?i)aws_?secret_?access_?key["']?[\t ]*[=:][\t ]*["']?([A-Za-z0-9/+=]{40})`},
		{ID: "builtin.pem", Name: "PEM private key",
			Pattern: `(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`},
		{ID: "builtin.url-userinfo", Name: "URL user:password@",
			Pattern: `(?i)\b[a-z][a-z0-9+.\-]*://[^/\s:@]*:([^/\s@]+)@`},
		{ID: "builtin.plaintext", Name: "plaintext/cleartext value",
			Pattern: `(?i)\b(?:plaintext|cleartext|plain-text|clear-text)[\t ]+` + value},
		{ID: "builtin.snmpv3-auth", Name: "SNMPv3 auth password",
			Pattern: `(?i)\bauth[\t ]+(?:md5|sha\w*)[\t ]+` + value},
		{ID: "builtin.snmpv3-priv", Name: "SNMPv3 priv password",
			Pattern: `(?i)\bpriv[\t ]+(?:aes|3des|des)\w*(?:[\t ]+\d+)?[\t ]+` + value},
	}
	for i := range rules {
		rules[i].Scope = "global"
		rules[i].Enabled = true
	}
	return rules
}

// tabPrefixes returns every prefix (>=3 chars) of tabPrefixKeywords as a
// regex alternation, longest first.
func tabPrefixes() string {
	seen := map[string]bool{}
	var out []string
	for _, k := range tabPrefixKeywords {
		for n := 3; n <= len(k); n++ {
			p := k[:n]
			if !seen[p] {
				seen[p] = true
				out = append(out, regexp.QuoteMeta(p))
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return strings.Join(out, "|")
}

// DefaultPromptPatterns detect password prompts at the end of recent RX.
var DefaultPromptPatterns = []string{
	`[Pp]assword:\s*$`,
	`(?i)\b(?:password|passphrase|passcode|pass phrase|secret|pin)[^\r\n:]{0,40}:\s*$`,
	`(?i)enter\s+(?:the\s+)?(?:pin|passcode|secret|password|passphrase)\b[^\r\n]*$`,
	`(?i)password\s+for\s+[^\r\n]*:\s*$`,
}

// Compile builds a RuleSet from the defaults (unless disabled) plus user
// rules. Disabled user rules are skipped. Invalid patterns or scopes are
// errors.
func Compile(user []contracts.RedactionRule, opt Options) (*RuleSet, error) {
	rs := &RuleSet{repl: []byte(DefaultReplacement)}
	if opt.Replacement != "" {
		rs.repl = []byte(opt.Replacement)
	}
	var all []contracts.RedactionRule
	nBuiltin := 0
	if !opt.NoDefaults {
		all = DefaultRules()
		nBuiltin = len(all)
	}
	all = append(all, user...)
	for i, r := range all {
		if !r.Enabled {
			continue
		}
		if r.Pattern == "" {
			return nil, fmt.Errorf("redact: rule %q: empty pattern", r.ID)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("redact: rule %q: %w", r.ID, err)
		}
		sc, err := parseScope(r.Scope)
		if err != nil {
			return nil, fmt.Errorf("redact: rule %q: %w", r.ID, err)
		}
		cr := rule{id: r.ID, re: re, group: re.NumSubexp() >= 1, scope: sc}
		if i < nBuiltin {
			cr.needles = builtinPrefilter[r.ID]
			cr.lineLocal = r.ID != "builtin.pem"
		}
		rs.rules = append(rs.rules, cr)
	}
	prompts := opt.PromptPatterns
	if prompts == nil {
		prompts = DefaultPromptPatterns
	}
	for _, p := range prompts {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("redact: prompt pattern %q: %w", p, err)
		}
		rs.prompts = append(rs.prompts, re)
	}
	rs.pemBeg = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	rs.pemEnd = regexp.MustCompile(`-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	return rs, nil
}

// MustCompile is Compile that panics; for defaults and tests.
func MustCompile(user []contracts.RedactionRule, opt Options) *RuleSet {
	rs, err := Compile(user, opt)
	if err != nil {
		panic(err)
	}
	return rs
}

// Replacement returns the mask bytes (shared; do not modify).
func (rs *RuleSet) Replacement() []byte { return rs.repl }

// Len returns the number of compiled rules.
func (rs *RuleSet) Len() int { return len(rs.rules) }

// span is a half-open byte interval [s, e).
type span struct{ s, e int }

// spans returns the merged, sorted intervals to mask in b for target t.
func (rs *RuleSet) spans(b []byte, t Target) []span {
	var out []span
	var lower []byte
	for i := range rs.rules {
		r := &rs.rules[i]
		if !r.scope.applies(t) {
			continue
		}
		if len(r.needles) == 0 {
			out = r.find(out, b, 0)
			continue
		}
		if lower == nil {
			lower = asciiLower(b)
		}
		if !r.lineLocal {
			if containsAny(lower, r.needles) {
				out = r.find(out, b, 0)
			}
			continue
		}
		for _, ln := range candidateLines(lower, r.needles) {
			out = r.find(out, b[ln.s:ln.e], ln.s)
		}
	}
	return mergeSpans(out)
}

// find appends the mask spans of r in b (offset by off) to out.
func (r *rule) find(out []span, b []byte, off int) []span {
	for _, m := range r.re.FindAllSubmatchIndex(b, -1) {
		s, e := m[0], m[1]
		if r.group {
			if m[2] < 0 {
				continue // optional group did not participate: nothing secret
			}
			s, e = m[2], m[3]
		}
		if e > s {
			out = append(out, span{s + off, e + off})
		}
	}
	return out
}

// asciiLower returns an ASCII-lowercased copy of b (same length, so offsets
// carry over; non-ASCII bytes are unchanged).
func asciiLower(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

func containsAny(b []byte, needles []string) bool {
	for _, n := range needles {
		if bytes.Contains(b, []byte(n)) {
			return true
		}
	}
	return false
}

// candidateLines returns the merged '\n'-delimited line ranges of b that
// contain at least one needle.
func candidateLines(b []byte, needles []string) []span {
	var out []span
	for _, n := range needles {
		nb := []byte(n)
		pos := 0
		for pos < len(b) {
			j := bytes.Index(b[pos:], nb)
			if j < 0 {
				break
			}
			j += pos
			ls := bytes.LastIndexByte(b[:j], '\n') + 1
			le := len(b)
			if k := bytes.IndexByte(b[j+len(nb):], '\n'); k >= 0 {
				le = j + len(nb) + k
			}
			out = append(out, span{ls, le})
			pos = le + 1
		}
	}
	return mergeSpans(out)
}

// mergeSpans sorts and merges overlapping or adjacent spans.
func mergeSpans(in []span) []span {
	if len(in) < 2 {
		return in
	}
	sort.Slice(in, func(i, j int) bool { return in[i].s < in[j].s })
	out := in[:1]
	for _, sp := range in[1:] {
		last := &out[len(out)-1]
		if sp.s <= last.e {
			if sp.e > last.e {
				last.e = sp.e
			}
			continue
		}
		out = append(out, sp)
	}
	return out
}

// Redact returns b with every secret masked. b is never modified; when
// nothing matches b itself is returned.
func (rs *RuleSet) Redact(b []byte, t Target) []byte {
	sp := rs.spans(b, t)
	if len(sp) == 0 {
		return b
	}
	out := make([]byte, 0, len(b)+len(sp)*len(rs.repl))
	prev := 0
	for _, x := range sp {
		out = append(out, b[prev:x.s]...)
		out = append(out, rs.repl...)
		prev = x.e
	}
	return append(out, b[prev:]...)
}

// RedactString is Redact for strings (exports, diagnostics, approval text).
func (rs *RuleSet) RedactString(s string, t Target) string {
	b := []byte(s)
	sp := rs.spans(b, t)
	if len(sp) == 0 {
		return s
	}
	return string(rs.Redact(b, t))
}

// Contains reports whether b contains anything that would be masked.
func (rs *RuleSet) Contains(b []byte, t Target) bool { return len(rs.spans(b, t)) > 0 }

// isPrompt reports whether the RX tail ends in a password prompt.
func (rs *RuleSet) isPrompt(tail []byte) bool {
	for _, re := range rs.prompts {
		if re.Match(tail) {
			return true
		}
	}
	return false
}
