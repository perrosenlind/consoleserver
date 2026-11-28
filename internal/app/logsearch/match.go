package logsearch

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Preset is a built-in search pattern (§20).
type Preset struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Pattern     string `json:"pattern"`
	// validate, when set, filters regex matches (e.g. a real IPv6 parse).
	validate func(string) bool
}

var presets = []Preset{
	{
		Name:        "ipv4",
		Description: "IPv4 addresses, optionally with a /prefix length",
		Pattern:     `\b(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:/(?:3[0-2]|[12]?[0-9]))?\b`,
	},
	{
		Name:        "ipv6",
		Description: "IPv6 addresses (full and compressed forms), optionally with a /prefix length",
		Pattern:     `(?i)(?:[0-9a-f]{0,4}:){2,7}(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-f]{1,4})?(?:/[0-9]{1,3})?`,
		validate:    validIPv6,
	},
	{
		Name:        "mac",
		Description: "MAC addresses (aa:bb:cc:dd:ee:ff, aa-bb-..., aabb.ccdd.eeff)",
		Pattern:     `(?i)\b(?:[0-9a-f]{2}([:-])(?:[0-9a-f]{2}[:-]){4}[0-9a-f]{2}|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\b`,
		validate:    validMAC,
	},
	{
		Name:        "interface",
		Description: "Network interface names (Gi1/0/1, TenGigabitEthernet1/1, port1, eth0, ge-0/0/0, ae1, vlan100, ...)",
		Pattern: `(?i)\b(?:(?:Gi(?:gabit)?(?:Ethernet)?|Te(?:nGig(?:abit)?(?:Ethernet)?|nGigE)?|Fa(?:st)?(?:Ethernet)?|Twe(?:ntyFiveGigE)?|Fo(?:rtyGig(?:abit)?E(?:thernet)?)?|Hu(?:ndredGig(?:E|abitEthernet))?|Eth(?:ernet)?|Po(?:rt-channel)?|Lo(?:opback)?|Tu(?:nnel)?|Se(?:rial)?|Vl(?:an)?|Mgmt|Management|port|wan|lan|dmz|internal|mgmt|ha|eth|ens|enp|eno|wlan|br|bond|lo)[0-9]+(?:[/.:][0-9]+)*` +
			`|(?:ge|xe|et|fe|ae|irb|em|fxp|me|reth)-?[0-9]+(?:[/.][0-9]+)*)\b`,
	},
	{
		Name:        "error",
		Description: "Errors and crashes: error, crash, panic, traceback, fatal, segfault, exception, oops, call trace",
		Pattern:     `(?i)\b(?:errors?|crash(?:ed|es)?|panic(?:ked)?|traceback|fatal|segfault|segmentation fault|exception|oops|call trace|core dump(?:ed)?|assert(?:ion)? failed)\b`,
	},
	{
		Name:        "serial",
		Description: "Serial-number-like tokens: 8-20 upper-case letters and digits with at least 2 letters and 3 digits (e.g. FT000001ABC)",
		Pattern:     `\b[A-Z0-9]{8,20}\b`,
		validate:    serialLike,
	},
}

// Presets returns the built-in presets.
func Presets() []Preset { return append([]Preset(nil), presets...) }

func presetByName(name string) (Preset, bool) {
	for _, p := range presets {
		if p.Name == name {
			return p, true
		}
	}
	return Preset{}, false
}

func validIPv6(s string) bool {
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is6() && strings.Count(s, ":") >= 2
}

func validMAC(s string) bool {
	if strings.Contains(s, ".") {
		return true
	}
	// Separators must be consistent (all ':' or all '-').
	return strings.Count(s, ":") == 5 || strings.Count(s, "-") == 5
}

func serialLike(s string) bool {
	var letters, digits int
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			digits++
		} else {
			letters++
		}
	}
	return letters >= 2 && digits >= 3
}

// maxSpans bounds the spans reported per line.
const maxSpans = 32

type rx struct {
	re       *regexp.Regexp
	validate func(string) bool
}

// matcher matches one line against the query text and the selected presets.
type matcher struct {
	plain []byte // case-sensitive literal (fast path)
	res   []rx
}

// MaxPatternLen bounds query text.
const MaxPatternLen = 1024

func newMatcher(query string, regex, ci bool, presetNames []string) (*matcher, error) {
	if len(query) > MaxPatternLen {
		return nil, contracts.Errf(contracts.ErrInvalid, "query too long")
	}
	if query == "" && len(presetNames) == 0 {
		return nil, contracts.Errf(contracts.ErrInvalid, "query or presets required")
	}
	if len(presetNames) > len(presets) {
		return nil, contracts.Errf(contracts.ErrInvalid, "too many presets")
	}
	m := &matcher{}
	if query != "" {
		switch {
		case regex:
			pat := query
			if ci {
				pat = "(?i)" + pat
			}
			re, err := regexp.Compile(pat)
			if err != nil {
				return nil, contracts.Errf(contracts.ErrInvalid, "invalid regex: "+err.Error())
			}
			m.res = append(m.res, rx{re: re})
		case ci:
			m.res = append(m.res, rx{re: regexp.MustCompile("(?i)" + regexp.QuoteMeta(query))})
		default:
			m.plain = []byte(query)
		}
	}
	seen := map[string]bool{}
	for _, n := range presetNames {
		p, ok := presetByName(n)
		if !ok {
			return nil, contracts.Errf(contracts.ErrInvalid, "unknown preset "+n)
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		m.res = append(m.res, rx{re: regexp.MustCompile(p.Pattern), validate: p.validate})
	}
	return m, nil
}

// match returns the byte spans of all matches in line (merged, sorted), or
// nil if there is none.
func (m *matcher) match(line string) [][2]int {
	var spans [][2]int
	if m.plain != nil {
		for off := 0; off <= len(line) && len(spans) < maxSpans; {
			i := strings.Index(line[off:], string(m.plain))
			if i < 0 {
				break
			}
			spans = append(spans, [2]int{off + i, off + i + len(m.plain)})
			off += i + len(m.plain) // plain is never empty
		}
	}
	for _, r := range m.res {
		for _, loc := range r.re.FindAllStringIndex(line, maxSpans) {
			if loc[1] == loc[0] {
				continue // empty matches carry no information
			}
			if r.validate != nil && !r.validate(line[loc[0]:loc[1]]) {
				continue
			}
			spans = append(spans, [2]int{loc[0], loc[1]})
		}
	}
	if len(spans) == 0 {
		return nil
	}
	return mergeSpans(spans)
}

func mergeSpans(s [][2]int) [][2]int {
	sort.Slice(s, func(i, j int) bool { return s[i][0] < s[j][0] || s[i][0] == s[j][0] && s[i][1] < s[j][1] })
	out := s[:1]
	for _, v := range s[1:] {
		last := &out[len(out)-1]
		if v[0] <= last[1] {
			if v[1] > last[1] {
				last[1] = v[1]
			}
			continue
		}
		out = append(out, v)
	}
	if len(out) > maxSpans {
		out = out[:maxSpans]
	}
	return out
}
