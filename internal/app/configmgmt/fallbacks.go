package configmgmt

import (
	"context"
	"io"
	"net"
	"regexp"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// builtinRisk flags well-known destructive commands as requiring approval
// when no risk service is wired in. It never allows silently what the risk
// service would block; it is only a conservative fallback.
type builtinRisk struct{ rules []riskRule }

type riskRule struct {
	id     string
	re     *regexp.Regexp
	action contracts.RiskAction
	reason string
}

// BuiltinRisk returns the fallback RiskEvaluator.
func BuiltinRisk() RiskEvaluator {
	mk := func(id, pat string, a contracts.RiskAction, reason string) riskRule {
		return riskRule{id: id, re: regexp.MustCompile(pat), action: a, reason: reason}
	}
	return builtinRisk{rules: []riskRule{
		mk("builtin.factory-reset", `(?i)^\s*(execute\s+factoryreset|request\s+system\s+zeroize|write\s+erase|erase\s+(startup-config|nvram:))`, contracts.RiskBlock, "factory reset / erase"),
		mk("builtin.format", `(?i)^\s*(format\s+\S+|execute\s+formatlogdisk|delete\s+/force\s+/recursive)`, contracts.RiskBlock, "storage format"),
		mk("builtin.reboot", `(?i)^\s*(reload\b|execute\s+(reboot|shutdown)|request\s+system\s+(reboot|halt|power-off))`, contracts.RiskApproval, "reboot / shutdown"),
		mk("builtin.mgmt-shutdown", `(?i)^\s*shutdown\s*$`, contracts.RiskApproval, "interface shutdown"),
		mk("builtin.delete-all", `(?i)^\s*(purge|delete)\s*$`, contracts.RiskApproval, "purge of a configuration table"),
	}}
}

func (b builtinRisk) Evaluate(_ context.Context, in RiskInput) (RiskDecision, error) {
	for _, r := range b.rules {
		if r.re.MatchString(in.Command) {
			return RiskDecision{Action: r.action, RuleID: r.id, Reason: r.reason}, nil
		}
	}
	return RiskDecision{Action: contracts.RiskAllow}, nil
}

// builtinRedactor masks common secrets in FortiOS/IOS/Junos configs.
type builtinRedactor struct{ res []*regexp.Regexp }

// BuiltinRedactor returns the fallback Redactor. Each pattern's group 1 is
// replaced with "<redacted>".
func BuiltinRedactor() Redactor {
	pats := []string{
		`(?i)\bset\s+(?:password|passwd|psksecret|secret|key|private-key|passphrase|auth-pwd|ppk-secret|sso-password)\s+(?:ENC\s+)?(\S.*)$`,
		`(?i)^\s*(?:enable\s+)?(?:secret|password)\s+(?:\d+\s+)?(\S+)\s*$`,
		`(?i)\busername\s+\S+.*\b(?:secret|password)\s+(?:\d+\s+)?(\S+)`,
		`(?i)\b(?:snmp-server\s+community)\s+(\S+)`,
		`(?i)\bkey-string\s+(?:\d+\s+)?(\S+)`,
		`(?i)\b(?:encrypted-password|pre-shared-key\s+ascii-text|authentication-key)\s+"?([^";\s]+)"?`,
		`(?i)\bsecret\s+"([^"]+)"`,
		`(?i)\b(?:tacacs-server|radius-server)\s+.*\bkey\s+(?:\d+\s+)?(\S+)`,
	}
	r := builtinRedactor{}
	for _, p := range pats {
		r.res = append(r.res, regexp.MustCompile(p))
	}
	return r
}

func (b builtinRedactor) Redact(_ string, text string) string {
	lines := strings.Split(text, "\n")
	for i, ln := range lines {
		for _, re := range b.res {
			ln = redactGroup(re, ln)
		}
		lines[i] = ln
	}
	return strings.Join(lines, "\n")
}

// redactGroup masks capture group 1 of every match (or the whole match).
func redactGroup(re *regexp.Regexp, s string) string {
	idx := re.FindAllStringSubmatchIndex(s, -1)
	if len(idx) == 0 {
		return s
	}
	out := make([]byte, 0, len(s))
	last := 0
	for _, m := range idx {
		a, z := m[0], m[1]
		if len(m) >= 4 && m[2] >= 0 {
			a, z = m[2], m[3]
		}
		if a < last {
			continue
		}
		out = append(out, s[last:a]...)
		out = append(out, "<redacted>"...)
		last = z
	}
	out = append(out, s[last:]...)
	return string(out)
}

type netDialer struct{}

func (netDialer) DialContext(ctx context.Context, network, address string) (io.ReadWriteCloser, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}
