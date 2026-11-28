package notify

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// lookup resolves an ${event.*} placeholder. raw reports that the value is
// already JSON and must be inserted verbatim (event.json, event.data, and
// non-string data values).
func lookup(ev contracts.Event, key string) (val string, raw bool, ok bool) {
	switch key {
	case "event.id":
		return ev.ID, false, true
	case "event.ts":
		return ev.TS.UTC().Format(time.RFC3339Nano), false, true
	case "event.severity":
		return ev.Severity, false, true
	case "event.category":
		return ev.Category, false, true
	case "event.type":
		return ev.Type, false, true
	case "event.message":
		return ev.Message, false, true
	case "event.session_id":
		return ev.SessionID, false, true
	case "event.adapter_id":
		return ev.AdapterID, false, true
	case "event.device_id":
		return ev.DeviceID, false, true
	case "event.source":
		return string(ev.Source), false, true
	case "event.json":
		b, _ := json.Marshal(ev)
		return string(b), true, true
	case "event.data":
		b, _ := json.Marshal(ev.Data)
		return string(b), true, true
	}
	if k, found := strings.CutPrefix(key, "event.data."); found {
		v, present := ev.Data[k]
		if !present {
			return "", false, true
		}
		if s, isStr := v.(string); isStr {
			return s, false, true
		}
		b, err := json.Marshal(v)
		if err != nil {
			return fmt.Sprint(v), false, true
		}
		return string(b), true, true
	}
	return "", false, false
}

// jsonEscape returns s escaped for inclusion inside a JSON string literal.
func jsonEscape(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

// render substitutes placeholders. When jsonMode is set, string values are
// JSON-escaped and raw values inserted verbatim.
func render(tpl string, ev contracts.Event, jsonMode bool) (string, error) {
	var b strings.Builder
	s := tpl
	for {
		i := strings.Index(s, "${")
		if i < 0 {
			b.WriteString(s)
			break
		}
		j := strings.IndexByte(s[i:], '}')
		if j < 0 {
			return "", fmt.Errorf("unterminated placeholder")
		}
		b.WriteString(s[:i])
		key := s[i+2 : i+j]
		v, raw, ok := lookup(ev, key)
		if !ok {
			return "", fmt.Errorf("unknown placeholder ${%s}", key)
		}
		if jsonMode && !raw {
			v = jsonEscape(v)
		}
		b.WriteString(v)
		s = s[i+j+1:]
	}
	return b.String(), nil
}

// RenderJSON renders a JSON body template and checks the result is valid JSON.
func RenderJSON(tpl string, ev contracts.Event) ([]byte, error) {
	out, err := render(tpl, ev, true)
	if err != nil {
		return nil, fmt.Errorf("template: %v", err)
	}
	if !json.Valid([]byte(out)) {
		return nil, fmt.Errorf("template does not render valid JSON")
	}
	return []byte(out), nil
}

// RenderText renders a plain-text template (ntfy title/message).
func RenderText(tpl string, ev contracts.Event) (string, error) {
	return render(tpl, ev, false)
}
