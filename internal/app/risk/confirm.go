package risk

import (
	"strings"

	"golang.org/x/text/unicode/norm"
)

// Critical-confirmation modes (global setting risk.critical_confirmation,
// stored as General.critical_confirmation).
const (
	// ConfirmClick: the Run anyway button alone confirms a critical rule.
	ConfirmClick = "click"
	// ConfirmPhraseRun: type RUN (default; short and layout independent).
	ConfirmPhraseRun = "phrase_run"
	// ConfirmPhraseDevice: type the device name.
	ConfirmPhraseDevice = "phrase_device"

	// RunPhrase is the phrase of ConfirmPhraseRun (and the fallback of
	// ConfirmPhraseDevice for a nameless device).
	RunPhrase = "RUN"
)

// ValidConfirmMode reports whether m is one of the three modes.
func ValidConfirmMode(m string) bool {
	return m == ConfirmClick || m == ConfirmPhraseRun || m == ConfirmPhraseDevice
}

// NormalizeConfirmMode maps "" and unknown values to the default
// (ConfirmPhraseRun).
func NormalizeConfirmMode(m string) string {
	if ValidConfirmMode(m) {
		return m
	}
	return ConfirmPhraseRun
}

// PhraseFor is the phrase an interactive user must type under mode for
// target t ("" = none, click only).
func PhraseFor(mode string, t Target) string {
	switch NormalizeConfirmMode(mode) {
	case ConfirmClick:
		return ""
	case ConfirmPhraseDevice:
		return ConfirmPhrase(t)
	}
	return RunPhrase
}

// NormalizePhrase prepares a typed or expected phrase for comparison:
// Unicode NFKC, surrounding space trimmed, case folded.
func NormalizePhrase(s string) string {
	return strings.ToLower(strings.TrimSpace(norm.NFKC.String(s)))
}

// PhraseMatches reports whether typed equals any non-empty accepted phrase
// after NormalizePhrase.
func PhraseMatches(typed string, accepted ...string) bool {
	t := NormalizePhrase(typed)
	if t == "" {
		return false
	}
	for _, a := range accepted {
		if n := NormalizePhrase(a); n != "" && n == t {
			return true
		}
	}
	return false
}
