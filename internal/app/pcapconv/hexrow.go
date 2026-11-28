package pcapconv

// Offset styles accepted by parseOffset.
type offsetStyle uint8

const (
	offset0x     offsetStyle = 1 << iota // "0x0010" followed by ':' or whitespace (FortiGate, tcpdump)
	offsetColon                          // "0010:" (Cisco IOS/IOS-XE)
	offsetSpaces                         // "0010  " at column 0 followed by two spaces (tshark -x)
)

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func isSpace(c byte) bool { return c == ' ' || c == '\t' }

// parseOffset recognizes a hex dump row and returns its offset and the text
// after the offset.
func parseOffset(s string, style offsetStyle) (off int, rest string, ok bool) {
	i := 0
	for i < len(s) && isSpace(s[i]) {
		i++
	}
	indented := i > 0
	prefixed := false
	if i+1 < len(s) && s[i] == '0' && (s[i+1] == 'x' || s[i+1] == 'X') {
		prefixed = true
		i += 2
	}
	start := i
	for i < len(s) && i-start < 9 {
		v, isHex := hexVal(s[i])
		if !isHex {
			break
		}
		off = off<<4 | int(v)
		i++
	}
	n := i - start
	if n < 4 || n > 8 {
		return 0, "", false
	}
	switch {
	case prefixed:
		if style&offset0x == 0 {
			return 0, "", false
		}
		if i < len(s) && s[i] == ':' {
			i++
		} else if i >= len(s) || !isSpace(s[i]) {
			return 0, "", false
		}
	case i < len(s) && s[i] == ':' && style&offsetColon != 0:
		i++
	case style&offsetSpaces != 0 && !indented && n == 4 && i+2 < len(s) && s[i] == ' ' && s[i+1] == ' ' && !isSpace(s[i+2]):
	default:
		return 0, "", false
	}
	return off, s[i:], true
}

// rowStop says why decodeRow stopped.
type rowStop uint8

const (
	stopEnd   rowStop = iota // end of text right after a hex group: maybe wrapped
	stopSep                  // explicit separator before an ASCII column
	stopToken                // a non-hex token after a single space (ASCII may have been read as hex)
	stopWant                 // the wanted number of bytes was decoded
)

// decodeRow decodes hex groups from s and appends them to dst. With want >= 0
// exactly want bytes are wanted (the next row's offset tells the size) and
// separators are ignored. With want < 0 decoding stops at the first
// separator that introduces an ASCII column (a tab, three or more spaces, or
// two spaces except tshark's mid-row gap) or after max bytes.
func decodeRow(dst []byte, s string, want, max int) ([]byte, int, rowStop) {
	got := 0
	i := 0
	lastTok := 0
	for {
		if want >= 0 && got >= want {
			return dst, got, stopWant
		}
		if want < 0 && got >= max {
			return dst, got, stopWant
		}
		j := i
		tab := false
		for j < len(s) && isSpace(s[j]) {
			if s[j] == '\t' {
				tab = true
			}
			j++
		}
		sep := j - i
		if j >= len(s) {
			if sep > 0 && got > 0 {
				return dst, got, stopSep
			}
			return dst, got, stopEnd
		}
		if want < 0 && got > 0 && (tab || sep >= 3 || (sep == 2 && !(got == 8 && lastTok == 2))) {
			return dst, got, stopSep
		}
		k := j
		for k < len(s) {
			if _, ok := hexVal(s[k]); !ok {
				break
			}
			k++
		}
		tl := k - j
		if k == len(s) && tl > 0 && (tl%2 != 0 || tl > 8) {
			// A hex group cut at the end of the text: likely a wrap.
			return dst, got, stopEnd
		}
		if tl == 0 || tl%2 != 0 || tl > 8 || (k < len(s) && !isSpace(s[k])) {
			if got == 0 && tab {
				// "0x0000\t\tE..": no hex at all
				return dst, got, stopSep
			}
			if sep >= 2 || tab {
				return dst, got, stopSep
			}
			return dst, got, stopToken
		}
		if want >= 0 && got+tl/2 > want {
			return dst, got, stopToken
		}
		for p := j; p < k; p += 2 {
			hi, _ := hexVal(s[p])
			lo, _ := hexVal(s[p+1])
			dst = append(dst, hi<<4|lo)
		}
		got += tl / 2
		lastTok = tl
		i = k
	}
}
