package risk

// Line erase modes: how a client clears the text left on a device's input
// line (vendor profile line_erase; Decision.LineErase). Many network OS
// prompts (FortiOS, notably its login prompt) ignore ^U, so the default
// sends one DEL per character first and ^U last.
const (
	EraseDel      = "del"        // DEL (0x7f) per character
	EraseBS       = "bs"         // BS (0x08) per character
	EraseCtrlU    = "ctrl-u"     // ^U (0x15) only
	EraseDelCtrlU = "del+ctrl-u" // DEL per character, then ^U
	EraseBSCtrlU  = "bs+ctrl-u"  // BS per character, then ^U

	DefaultLineErase = EraseDelCtrlU
)

// ValidLineErase reports whether m is a known erase mode ("" is not).
func ValidLineErase(m string) bool {
	switch m {
	case EraseDel, EraseBS, EraseCtrlU, EraseDelCtrlU, EraseBSCtrlU:
		return true
	}
	return false
}

// NormLineErase returns m when valid, else DefaultLineErase.
func NormLineErase(m string) string {
	if ValidLineErase(m) {
		return m
	}
	return DefaultLineErase
}

// EraseBytes returns the bytes that erase an n-character input line in
// mode (unknown modes use DefaultLineErase; n is clamped to [0, max]).
func EraseBytes(mode string, n, max int) []byte {
	mode = NormLineErase(mode)
	if n < 0 {
		n = 0
	}
	if max > 0 && n > max {
		n = max
	}
	var ch byte
	switch mode {
	case EraseDel, EraseDelCtrlU:
		ch = cDEL
	case EraseBS, EraseBSCtrlU:
		ch = cBS
	}
	out := make([]byte, 0, n+1)
	if ch != 0 {
		for i := 0; i < n; i++ {
			out = append(out, ch)
		}
	}
	if mode == EraseCtrlU || mode == EraseDelCtrlU || mode == EraseBSCtrlU {
		out = append(out, cU)
	}
	return out
}

// isErase reports whether data is a non-empty run of line-editing erase
// bytes only (BS, DEL, ^U, ^W, ^C): what a Cancel sends in any mode.
func isErase(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	for _, c := range data {
		switch c {
		case cBS, cDEL, cU, cW, cC:
		default:
			return false
		}
	}
	return true
}
