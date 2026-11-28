package diag

import (
	"fmt"
	"regexp"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Redactor masks secrets in text. Every text byte that goes into a bundle
// passes through it. Redact returns the masked text and the number of
// replacements made. It may return text itself if nothing matched, and it
// must not keep text.
type Redactor interface {
	Redact(text []byte) (out []byte, count int)
}

// Mask replaces redacted text.
const Mask = "***"

// RuleRedactor applies contracts.RedactionRule patterns (§21). If a rule has
// a capture group, only group 1 is masked; otherwise the whole match is.
type RuleRedactor struct {
	res []*regexp.Regexp
}

// NewRuleRedactor compiles the enabled rules. Every rule's scope is honoured
// as global, because a bundle mixes sources; scoping is the caller's job.
func NewRuleRedactor(rules []contracts.RedactionRule) (*RuleRedactor, error) {
	r := &RuleRedactor{}
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			return nil, fmt.Errorf("diag: redaction rule %s: %w", rule.ID, err)
		}
		r.res = append(r.res, re)
	}
	return r, nil
}

// Redact implements Redactor.
func (r *RuleRedactor) Redact(text []byte) ([]byte, int) {
	total := 0
	for _, re := range r.res {
		locs := re.FindAllSubmatchIndex(text, -1)
		if len(locs) == 0 {
			continue
		}
		out := make([]byte, 0, len(text))
		last := 0
		for _, loc := range locs {
			start, end := loc[0], loc[1]
			if len(loc) >= 4 && loc[2] >= 0 {
				start, end = loc[2], loc[3]
			}
			if start < last {
				continue
			}
			out = append(out, text[last:start]...)
			out = append(out, Mask...)
			last = end
			total++
		}
		text = append(out, text[last:]...)
	}
	return text, total
}
