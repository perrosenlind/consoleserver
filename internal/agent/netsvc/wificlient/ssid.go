package wificlient

import (
	"encoding/hex"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// An SSID is 0..32 arbitrary bytes. The API shows it as text, but only when
// that text is exact: an SSID that is not valid UTF-8 (or contains control
// characters) is shown with each offending byte escaped as \xNN, and the
// exact bytes travel alongside as lower-case hex in an ssid_hex field.

// displaySSID returns the safe display form of raw and, when that differs
// from raw, its hex encoding.
func displaySSID(raw string) (display, hexForm string) {
	if utf8.ValidString(raw) && !strings.ContainsFunc(raw, unicode.IsControl) {
		return raw, ""
	}
	var b strings.Builder
	for i := 0; i < len(raw); {
		r, n := utf8.DecodeRuneInString(raw[i:])
		if (r == utf8.RuneError && n <= 1) || unicode.IsControl(r) {
			for j := 0; j < n; j++ {
				fmt.Fprintf(&b, `\x%02x`, raw[i+j])
			}
		} else {
			b.WriteString(raw[i : i+n])
		}
		i += n
	}
	return b.String(), hex.EncodeToString([]byte(raw))
}

// decodeSSIDHex decodes an ssid_hex value (at most 32 bytes).
func decodeSSIDHex(h string) (string, error) {
	if len(h) > 64 {
		return "", invalid("ssid_hex must be at most 32 bytes")
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return "", invalid("ssid_hex must be hexadecimal")
	}
	return string(b), nil
}

// rawSSID returns the exact SSID bytes of a scan result.
func (r ScanResult) rawSSID() string { return rawSSID(r.SSID, r.SSIDHex) }

// rawSSID returns the exact SSID bytes of a profile.
func (p Profile) rawSSID() string { return rawSSID(p.SSID, p.SSIDHex) }

func rawSSID(display, h string) string {
	if h != "" {
		if s, err := decodeSSIDHex(h); err == nil {
			return s
		}
	}
	return display
}
