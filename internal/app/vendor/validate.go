package vendor

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/app/risk"
)

// checkRiskDefs validates risk rule definitions (duplicate ids, action,
// regex, self-test examples) and applies the default action (approval).
func checkRiskDefs(defs []RiskDef, bad func(string, ...any)) {
	ids := map[string]bool{}
	for i := range defs {
		r := &defs[i]
		where := "risk " + r.ID
		if ids[r.ID] {
			bad("%s: duplicate id", where)
		}
		ids[r.ID] = true
		switch r.Action {
		case "":
			r.Action = "approval"
		case "block", "confirm", "approval", "allow":
		default:
			bad("%s: invalid action %q", where, r.Action)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			bad("%s: %v", where, err)
			continue
		}
		for _, ex := range r.Match {
			if !re.MatchString(ex) {
				bad("%s: example %q should match", where, ex)
			}
		}
		for _, ex := range r.NoMatch {
			if re.MatchString(ex) {
				bad("%s: example %q should not match", where, ex)
			}
		}
	}
}

// compileCommon validates the cross-vendor (global) risk rules of
// common.yaml.
func compileCommon(c *Common) error {
	ve := &ValidationError{File: "common"}
	checkRiskDefs(c.Risk, func(format string, a ...any) { ve.Errors = append(ve.Errors, fmt.Sprintf(format, a...)) })
	if len(ve.Errors) > 0 {
		return ve
	}
	return nil
}

// compileProfile performs semantic validation (beyond JSON Schema), applies
// defaults and compiles all regexes of p. All problems are reported together.
func compileProfile(p *Profile) error {
	ve := &ValidationError{File: p.ID}
	bad := func(format string, a ...any) { ve.Errors = append(ve.Errors, fmt.Sprintf(format, a...)) }

	if p.LineErase != "" && !risk.ValidLineErase(p.LineErase) {
		bad("line_erase: unknown mode %q", p.LineErase)
	}
	plat := map[string]bool{}
	for _, pl := range p.Platforms {
		if plat[pl.ID] {
			bad("duplicate platform %q", pl.ID)
		}
		plat[pl.ID] = true
	}
	checkPlatforms := func(where string, ids []string) {
		for _, id := range ids {
			if !plat[id] {
				bad("%s: unknown platform %q", where, id)
			}
		}
	}

	// Fingerprint rules.
	ruleIDs := map[string]bool{}
	fp := &p.Fingerprint
	for _, set := range [][]MatchRule{fp.Prompts, fp.Banners, fp.Rules} {
		if len(set) > maxRules {
			bad("too many fingerprint rules (%d > %d)", len(set), maxRules)
		}
		for i := range set {
			r := &set[i]
			where := "fingerprint rule " + r.ID
			if ruleIDs[r.ID] {
				bad("%s: duplicate id", where)
			}
			ruleIDs[r.ID] = true
			pat := r.Pattern
			if r.IgnoreCase {
				pat = "(?i)" + pat
			}
			re, err := regexp.Compile(pat)
			if err != nil {
				bad("%s: %v", where, err)
				continue
			}
			r.re = re
			for _, n := range re.SubexpNames() {
				if n != "" && n != FieldPlatform && fieldIndex(n) < 0 {
					bad("%s: unknown named capture %q", where, n)
				}
			}
			if r.Platform != "" && !plat[r.Platform] {
				bad("%s: unknown platform %q", where, r.Platform)
			}
			for k, v := range r.Set {
				if k != FieldPlatform && fieldIndex(k) < 0 {
					bad("%s: unknown set field %q", where, k)
				}
				if k == FieldPlatform && !plat[v] {
					bad("%s: set platform %q unknown", where, v)
				}
			}
			for k, m := range r.Map {
				if k != FieldPlatform && fieldIndex(k) < 0 {
					bad("%s: unknown map field %q", where, k)
				}
				if k == FieldPlatform {
					for _, v := range m {
						if !plat[v] {
							bad("%s: map platform %q unknown", where, v)
						}
					}
				}
			}
		}
	}
	probeIDs := map[string]bool{}
	for _, pr := range fp.Probes {
		if probeIDs[pr.ID] {
			bad("probe %s: duplicate id", pr.ID)
		}
		probeIDs[pr.ID] = true
		checkPlatforms("probe "+pr.ID, pr.Platforms)
	}

	// CLI library.
	if len(p.CLI.Commands) > maxCommands {
		bad("too many commands (%d > %d)", len(p.CLI.Commands), maxCommands)
	}
	cmdIDs := map[string]bool{}
	for i := range p.CLI.Commands {
		c := &p.CLI.Commands[i]
		c.ID = commandID(*c)
		where := "command " + c.ID
		if c.ID == "" {
			bad("command %d: empty template", i)
			continue
		}
		if cmdIDs[c.ID] {
			bad("%s: duplicate id", where)
		}
		cmdIDs[c.ID] = true
		if err := checkTemplate(c.Template); err != nil {
			bad("%s: %v", where, err)
		}
		if c.Mode == "" {
			c.Mode = ModeExec
		}
		if c.Risk == "" {
			c.Risk = RiskLow
		}
		checkPlatforms(where, c.Platforms)
	}

	// Risk and redaction.
	for i := range p.Risk.Risk {
		checkPlatforms("risk "+p.Risk.Risk[i].ID, p.Risk.Risk[i].Platforms)
	}
	checkRiskDefs(p.Risk.Risk, bad)
	redIDs := map[string]bool{}
	for _, r := range p.Risk.Redaction {
		where := "redaction " + r.ID
		if redIDs[r.ID] {
			bad("%s: duplicate id", where)
		}
		redIDs[r.ID] = true
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			bad("%s: %v", where, err)
			continue
		}
		for _, ex := range r.Match {
			m := re.FindStringSubmatch(ex)
			switch {
			case m == nil:
				bad("%s: example %q should match", where, ex)
			case len(m) > 1 && m[1] == "":
				bad("%s: example %q: capture group 1 is empty", where, ex)
			}
		}
		for _, ex := range r.NoMatch {
			if re.MatchString(ex) {
				bad("%s: example %q should not match", where, ex)
			}
		}
	}

	// Highlight.
	if err := compileHighlight(p.Highlight, p.ID); err != nil {
		bad("%v", err)
	}

	// Capture.
	capIDs := map[string]bool{}
	for i := range p.Capture.Procedures {
		cp := &p.Capture.Procedures[i]
		where := "capture " + cp.ID
		if capIDs[cp.ID] {
			bad("%s: duplicate id", where)
		}
		capIDs[cp.ID] = true
		checkPlatforms(where, cp.Platforms)
		if err := cp.compile(); err != nil {
			bad("%s: %v", where, err)
		}
		if cp.Deploy.Strategy == DeployCommit && len(cp.Deploy.Commit) == 0 {
			bad("%s: commit strategy requires commit commands", where)
		}
	}

	if len(ve.Errors) > 0 {
		return ve
	}
	return nil
}

func checkTemplate(t string) error {
	depth := 0
	for _, r := range t {
		switch r {
		case '{':
			depth++
			if depth > 1 {
				return fmt.Errorf("nested '{' in template %q", t)
			}
		case '}':
			depth--
			if depth < 0 {
				return fmt.Errorf("unbalanced '}' in template %q", t)
			}
		}
	}
	if depth != 0 {
		return fmt.Errorf("unclosed '{' in template %q", t)
	}
	return nil
}

// jsUnportable lists RE2 constructs that are not valid (or differ) in JavaScript.
var jsUnportable = []string{"(?i", "(?s", "(?m", "(?U", "(?P<", "(?<", `\A`, `\z`, `\Q`, `\E`, "[[:", `\pL`, `\pN`}

// compileHighlight validates highlight rules: known class, RE2-compilable and
// free of constructs that JavaScript does not support.
func compileHighlight(h HighlightSpec, owner string) error {
	var errs []string
	for i, r := range h.Rules {
		where := fmt.Sprintf("highlight %s[%d]", owner, i)
		if !contains(highlightClasses, r.Class) {
			errs = append(errs, fmt.Sprintf("%s: unknown class %q", where, r.Class))
		}
		if r.Flags != "" && r.Flags != "i" {
			errs = append(errs, fmt.Sprintf("%s: unsupported flags %q", where, r.Flags))
		}
		for _, bad := range jsUnportable {
			if strings.Contains(r.Pattern, bad) {
				errs = append(errs, fmt.Sprintf("%s: construct %q is not JavaScript-portable", where, bad))
			}
		}
		pat := r.Pattern
		if r.Flags == "i" {
			pat = "(?i)" + pat
		}
		if re, err := regexp.Compile(pat); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", where, err))
		} else {
			if re.MatchString("") {
				errs = append(errs, fmt.Sprintf("%s: pattern matches the empty string", where))
			}
			if r.Group < 0 || r.Group > re.NumSubexp() {
				errs = append(errs, fmt.Sprintf("%s: group %d out of range (pattern has %d capture groups)", where, r.Group, re.NumSubexp()))
			}
		}
	}
	if len(errs) > 0 {
		return &ValidationError{File: owner, Errors: errs}
	}
	return nil
}
