package wificlient

import "strings"

// splitTerse splits one line of `nmcli -t -e yes` tabular output into its
// fields. With escaping enabled nmcli writes ':' inside values as `\:` and
// '\' as `\\`; field separators are bare ':'. The returned fields are
// unescaped.
func splitTerse(line string) []string {
	var out []string
	var b strings.Builder
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && i+1 < len(line):
			i++
			b.WriteByte(line[i])
		case c == ':':
			out = append(out, b.String())
			b.Reset()
		default:
			b.WriteByte(c)
		}
	}
	return append(out, b.String())
}

// splitKV splits a `nmcli -t -e yes` multiline ("key:value") line at the
// first ':'. Keys never contain ':'; the value is unescaped.
func splitKV(line string) (key, value string, ok bool) {
	i := strings.IndexByte(line, ':')
	if i <= 0 {
		return "", "", false
	}
	return line[:i], unescapeTerse(line[i+1:]), true
}

func unescapeTerse(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// parseKV parses multiline terse output into a map. Repeated keys of the
// form NAME[n] (e.g. IP4.ADDRESS[1]) are collected under NAME in order.
// At most maxLines lines are read.
func parseKV(out string, maxLines int) map[string][]string {
	m := map[string][]string{}
	for n, line := range strings.Split(out, "\n") {
		if n >= maxLines {
			break
		}
		line = strings.TrimRight(line, "\r")
		k, v, ok := splitKV(line)
		if !ok {
			continue
		}
		if i := strings.IndexByte(k, '['); i > 0 && strings.HasSuffix(k, "]") {
			k = k[:i]
		}
		m[k] = append(m[k], v)
	}
	return m
}

// first returns the first value of key or "".
func first(m map[string][]string, key string) string {
	if v := m[key]; len(v) > 0 {
		return v[0]
	}
	return ""
}

// nmEmpty reports whether an nmcli value means "unset".
func nmEmpty(v string) bool { return v == "" || v == "--" }

// splitList splits an nmcli list value ("a,b" or "a, b").
func splitList(v string) []string {
	if nmEmpty(v) {
		return nil
	}
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// lines splits output into at most max non-empty lines.
func lines(out string, max int) []string {
	var res []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimRight(l, "\r")
		if l == "" {
			continue
		}
		if len(res) >= max {
			break
		}
		res = append(res, l)
	}
	return res
}
