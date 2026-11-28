package diff

import (
	"regexp"
	"slices"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// vendorComments maps a vendor family to the regular expressions that
// identify whole-line comments in its configuration syntax.
var vendorComments = map[string][]string{
	"generic":  {`^\s*(#|;|//|!)`},
	"fortinet": {`^\s*#`},
	"cisco":    {`^\s*!`},
	"arista":   {`^\s*!`},
	"juniper":  {`^\s*#`, `^\s*/\*.*\*/\s*$`},
	"mikrotik": {`^\s*#`},
	"linux":    {`^\s*#`},
}

var vendorAliases = map[string]string{
	"fortigate": "fortinet",
	"fortios":   "fortinet",
	"ios":       "cisco",
	"ios-xe":    "cisco",
	"nxos":      "cisco",
	"asa":       "cisco",
	"eos":       "arista",
	"junos":     "juniper",
	"routeros":  "mikrotik",
	"":          "generic",
}

// Vendors returns the canonical vendor names that have comment presets, sorted.
func Vendors() []string {
	out := make([]string, 0, len(vendorComments))
	for k := range vendorComments {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// CommentPatterns returns the preset comment regexes for vendor (case
// insensitive, aliases such as "fortigate" or "junos" accepted; "" means
// generic). Unknown vendors yield an invalid_argument error.
func CommentPatterns(vendor string) ([]string, error) {
	v := strings.ToLower(strings.TrimSpace(vendor))
	if a, ok := vendorAliases[v]; ok {
		v = a
	}
	p, ok := vendorComments[v]
	if !ok {
		return nil, &contracts.Error{
			Code:    contracts.ErrInvalid,
			Message: "unknown vendor for comment presets: " + vendor,
			Details: map[string]any{"vendors": Vendors()},
		}
	}
	return slices.Clone(p), nil
}

// maxPatterns bounds user-supplied comment patterns.
const maxPatterns = 32

// compileComments builds the matcher list for opt; nil when comments are not
// ignored.
func compileComments(opt Options) ([]*regexp.Regexp, error) {
	if !opt.IgnoreComments {
		return nil, nil
	}
	var src []string
	if opt.Vendor != "" || len(opt.CommentPatterns) == 0 {
		p, err := CommentPatterns(opt.Vendor)
		if err != nil {
			return nil, err
		}
		src = p
	}
	if len(opt.CommentPatterns) > maxPatterns {
		return nil, contracts.Errf(contracts.ErrInvalid, "too many comment patterns")
	}
	src = append(src, opt.CommentPatterns...)
	out := make([]*regexp.Regexp, 0, len(src))
	for _, s := range src {
		if len(s) > 1024 {
			return nil, contracts.Errf(contracts.ErrInvalid, "comment pattern too long")
		}
		re, err := regexp.Compile(s)
		if err != nil {
			return nil, &contracts.Error{Code: contracts.ErrInvalid, Message: "invalid comment pattern: " + err.Error(),
				Details: map[string]any{"pattern": s}}
		}
		out = append(out, re)
	}
	return out, nil
}

func isComment(line string, pats []*regexp.Regexp) bool {
	for _, re := range pats {
		if re.MatchString(line) {
			return true
		}
	}
	return false
}
