package workflow

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/expr"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func jsonSize(v any) (int, error) {
	b, err := json.Marshal(v)
	return len(b), err
}

func pStr(p map[string]any, k string) string {
	v, ok := p[k]
	if !ok || v == nil {
		return ""
	}
	return expr.String(v)
}

func pInt(p map[string]any, k string, def int) (int, error) {
	v, ok := p[k]
	if !ok || v == nil || v == "" {
		return def, nil
	}
	switch x := v.(type) {
	case int64:
		return int(x), nil
	case int:
		return x, nil
	case float64:
		if x != math.Trunc(x) {
			return 0, fmt.Errorf("param %q: not an integer", k)
		}
		return int(x), nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(x))
		if err != nil {
			return 0, fmt.Errorf("param %q: not an integer", k)
		}
		return n, nil
	}
	return 0, fmt.Errorf("param %q: not an integer", k)
}

func pBool(p map[string]any, k string, def bool) bool {
	v, ok := p[k]
	if !ok || v == nil || v == "" {
		return def
	}
	return expr.Truthy(v)
}

// pDur parses a duration param: Go duration string or number of seconds.
func pDur(p map[string]any, k string, def time.Duration) (time.Duration, error) {
	v, ok := p[k]
	if !ok || v == nil || v == "" {
		return def, nil
	}
	switch x := v.(type) {
	case string:
		d, err := time.ParseDuration(strings.TrimSpace(x))
		if err != nil {
			return 0, fmt.Errorf("param %q: bad duration %q", k, x)
		}
		if d < 0 {
			return 0, fmt.Errorf("param %q: negative duration", k)
		}
		return d, nil
	case int64, int, float64:
		f, _ := strconv.ParseFloat(expr.String(x), 64)
		if f < 0 {
			return 0, fmt.Errorf("param %q: negative duration", k)
		}
		return time.Duration(f * float64(time.Second)), nil
	}
	return 0, fmt.Errorf("param %q: bad duration", k)
}

func pMap(p map[string]any, k string) map[string]any {
	m, _ := p[k].(map[string]any)
	return m
}

func pStrList(p map[string]any, k string) []string {
	switch x := p[k].(type) {
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			out = append(out, expr.String(e))
		}
		return out
	case []string:
		return x
	case string:
		if x == "" {
			return nil
		}
		return []string{x}
	}
	return nil
}

func invalid(f string, a ...any) error {
	return Permanent(contracts.Errf(contracts.ErrInvalid, fmt.Sprintf(f, a...)))
}

func unavailable(what string) error {
	return Permanent(contracts.Errf(contracts.ErrUnavailable, what+" is not configured"))
}

func isTemplated(v any) bool {
	s, ok := v.(string)
	return ok && strings.Contains(s, "${")
}
