package syslogd

import (
	"bytes"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Message formats.
const (
	FormatRFC3164 = "rfc3164"
	FormatRFC5424 = "rfc5424"
	FormatRaw     = "raw" // no valid PRI; whole datagram kept as message
)

// Message is one received syslog message.
type Message struct {
	Seq       uint64    `json:"seq"`
	Received  time.Time `json:"received"` // UTC, when the agent received it
	Receiver  string    `json:"receiver"`
	Transport string    `json:"transport"` // udp | tcp
	Remote    string    `json:"remote"`    // sender ip:port
	Local     string    `json:"local"`     // local listen address

	Format         string    `json:"format"`
	Facility       int       `json:"facility"`
	Severity       int       `json:"severity"`
	Timestamp      time.Time `json:"timestamp,omitzero"` // sender timestamp (UTC), if present
	Hostname       string    `json:"hostname,omitempty"`
	App            string    `json:"app,omitempty"`
	ProcID         string    `json:"procid,omitempty"`
	MsgID          string    `json:"msgid,omitempty"`
	StructuredData string    `json:"structured_data,omitempty"`
	Text           string    `json:"message"`
}

// Severity and facility names (RFC 5424 §6.2.1).
var (
	SeverityNames = []string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}
	FacilityNames = []string{"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron",
		"authpriv", "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4",
		"local5", "local6", "local7"}
)

// parsePRI parses "<N>" at the start of b. ok is false if absent/invalid.
func parsePRI(b []byte) (pri int, rest []byte, ok bool) {
	if len(b) < 3 || b[0] != '<' {
		return 0, b, false
	}
	end := bytes.IndexByte(b[:min(len(b), 5)], '>')
	if end < 2 {
		return 0, b, false
	}
	digits := b[1:end]
	if len(digits) > 1 && digits[0] == '0' {
		return 0, b, false
	}
	n, err := strconv.Atoi(string(digits))
	if err != nil || n < 0 || n > 191 {
		return 0, b, false
	}
	return n, b[end+1:], true
}

// cleanText trims trailing CR/LF/NUL and makes the text valid UTF-8.
func cleanText(b []byte) string {
	b = bytes.TrimRight(b, "\r\n\x00")
	s := string(b)
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	return s
}

// Parse parses one syslog message (RFC 5424, else RFC 3164, else raw). It
// never fails: unparsable input yields Format "raw", user.notice (RFC 3164
// §4.3.3 default) and the whole input as text. now is used to infer the
// missing year of RFC 3164 timestamps.
func Parse(b []byte, now time.Time) Message {
	now = now.UTC()
	pri, rest, ok := parsePRI(b)
	if !ok {
		return Message{Format: FormatRaw, Facility: 1, Severity: 5, Text: cleanText(b)}
	}
	m := Message{Facility: pri / 8, Severity: pri % 8}
	if len(rest) >= 2 && rest[0] == '1' && rest[1] == ' ' {
		if parse5424(&m, rest[2:]) {
			return m
		}
		m = Message{Facility: pri / 8, Severity: pri % 8}
	}
	parse3164(&m, rest, now)
	return m
}

// nextField splits off a space-terminated token.
func nextField(b []byte) (string, []byte, bool) {
	i := bytes.IndexByte(b, ' ')
	if i <= 0 {
		if len(b) > 0 && i < 0 {
			return string(b), nil, true
		}
		return "", b, false
	}
	return string(b[:i]), b[i+1:], true
}

func nilv(s string) string {
	if s == "-" {
		return ""
	}
	return s
}

var bom = []byte{0xEF, 0xBB, 0xBF}

func parse5424(m *Message, b []byte) bool {
	var ts, host, app, proc, msgid string
	var ok bool
	for _, dst := range []*string{&ts, &host, &app, &proc, &msgid} {
		if *dst, b, ok = nextField(b); !ok {
			return false
		}
	}
	if len(host) > 255 || len(app) > 48 || len(proc) > 128 || len(msgid) > 32 {
		return false
	}
	if ts != "-" {
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			return false
		}
		m.Timestamp = t.UTC()
	}
	sd, rest, ok := parseSD(b)
	if !ok {
		return false
	}
	if len(rest) > 0 {
		if rest[0] != ' ' {
			return false
		}
		rest = bytes.TrimPrefix(rest[1:], bom)
	}
	m.Format = FormatRFC5424
	m.Hostname, m.App, m.ProcID, m.MsgID = nilv(host), nilv(app), nilv(proc), nilv(msgid)
	m.StructuredData = sd
	m.Text = cleanText(rest)
	return true
}

// parseSD consumes STRUCTURED-DATA: "-" or one or more [id k="v" ...]
// elements, honouring \" \\ \] escapes in values.
func parseSD(b []byte) (string, []byte, bool) {
	if len(b) == 0 {
		return "", nil, false
	}
	if b[0] == '-' {
		return "", b[1:], true
	}
	i := 0
	for i < len(b) && b[i] == '[' {
		inQuote := false
		j := i + 1
		closed := false
		for ; j < len(b); j++ {
			c := b[j]
			if inQuote {
				if c == '\\' && j+1 < len(b) {
					j++
					continue
				}
				if c == '"' {
					inQuote = false
				}
				continue
			}
			if c == '"' {
				inQuote = true
			} else if c == ']' {
				closed = true
				break
			}
		}
		if !closed || j == i+1 {
			return "", b, false
		}
		i = j + 1
	}
	if i == 0 {
		return "", b, false
	}
	return string(b[:i]), b[i:], true
}

var months = map[string]time.Month{"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}

// parse3164Time parses "Mmm dd hh:mm:ss" (dd may be space padded). The
// sender's timezone is unknown; the time is interpreted as UTC. A missing
// year is taken from now; a result more than one day in the future is
// moved to the previous year (December messages received in January).
func parse3164Time(b []byte, now time.Time) (time.Time, []byte, bool) {
	if len(b) < 15 {
		return time.Time{}, b, false
	}
	mon, ok := months[string(b[0:3])]
	if !ok || b[3] != ' ' || b[6] != ' ' || b[9] != ':' || b[12] != ':' {
		return time.Time{}, b, false
	}
	day, err := strconv.Atoi(strings.TrimLeft(string(b[4:6]), " "))
	if err != nil || day < 1 || day > 31 {
		return time.Time{}, b, false
	}
	hh, err1 := strconv.Atoi(string(b[7:9]))
	mm, err2 := strconv.Atoi(string(b[10:12]))
	ss, err3 := strconv.Atoi(string(b[13:15]))
	if err1 != nil || err2 != nil || err3 != nil || hh > 23 || mm > 59 || ss > 60 {
		return time.Time{}, b, false
	}
	t := time.Date(now.Year(), mon, day, hh, mm, ss, 0, time.UTC)
	if t.Sub(now) > 24*time.Hour {
		t = t.AddDate(-1, 0, 0)
	}
	rest := b[15:]
	if len(rest) > 0 && rest[0] == ' ' {
		rest = rest[1:]
	}
	return t, rest, true
}

func isTagChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == '/'
}

func parse3164(m *Message, b []byte, now time.Time) {
	m.Format = FormatRFC3164
	t, rest, ok := parse3164Time(b, now)
	if ok {
		m.Timestamp = t
		// HOSTNAME follows a valid timestamp.
		if h, r, ok := nextField(rest); ok && r != nil && !strings.HasSuffix(h, ":") && !strings.Contains(h, "[") {
			m.Hostname = h
			rest = r
		}
	} else {
		rest = b
	}
	// TAG[PID]: MSG
	i := 0
	for i < len(rest) && i < 48 && isTagChar(rest[i]) {
		i++
	}
	if i > 0 && i < len(rest) {
		tag := string(rest[:i])
		r := rest[i:]
		pid := ""
		if r[0] == '[' {
			if j := bytes.IndexByte(r, ']'); j > 1 && j <= 129 {
				pid = string(r[1:j])
				r = r[j+1:]
			} else {
				m.Text = cleanText(rest)
				return
			}
		}
		if len(r) > 0 && r[0] == ':' {
			m.App, m.ProcID = tag, pid
			r = r[1:]
			if len(r) > 0 && r[0] == ' ' {
				r = r[1:]
			}
			m.Text = cleanText(r)
			return
		}
	}
	m.Text = cleanText(rest)
}
