package workflow

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/expr"
)

var (
	ifacePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,31}$`)
	refPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$`)
)

// CoerceInputs validates raw inputs against the definition and returns the
// typed values: text/ip/subnet/interface/file/device/device_group/secret are
// strings (ip/subnet canonicalized; secret = the secret reference, never the
// value), integer is int64, boolean is bool, timeout is a Go duration string.
// Unknown inputs are rejected; missing inputs take defaults or fail when
// required.
func (d *Definition) CoerceInputs(raw map[string]any) (map[string]any, error) {
	out := map[string]any{}
	var probs []string
	known := map[string]bool{}
	for _, in := range d.Inputs {
		known[in.Name] = true
		v, ok := raw[in.Name]
		if !ok || v == nil {
			if in.Default != nil {
				v = in.Default
			} else if in.Required {
				probs = append(probs, fmt.Sprintf("input %q is required", in.Name))
				continue
			} else {
				continue
			}
		}
		c, err := coerceInput(in, v)
		if err != nil {
			probs = append(probs, fmt.Sprintf("input %q: %v", in.Name, err))
			continue
		}
		out[in.Name] = c
	}
	for k := range raw {
		if !known[k] {
			probs = append(probs, fmt.Sprintf("unknown input %q", k))
		}
	}
	if len(probs) > 0 {
		return nil, &ValidationError{Problems: probs}
	}
	return out, nil
}

func asString(v any) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case json.Number:
		return x.String(), nil
	case int, int64, float64, bool:
		return expr.String(x), nil
	}
	return "", fmt.Errorf("expected a string, got %T", v)
}

func coerceInput(in Input, v any) (any, error) {
	var out any
	switch in.Type {
	case InputInteger:
		var i int64
		switch x := v.(type) {
		case int:
			i = int64(x)
		case int64:
			i = x
		case float64:
			if x != math.Trunc(x) || math.Abs(x) > 1<<53 {
				return nil, fmt.Errorf("not an integer")
			}
			i = int64(x)
		case json.Number:
			n, err := x.Int64()
			if err != nil {
				return nil, fmt.Errorf("not an integer")
			}
			i = n
		case string:
			n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
			if err != nil {
				return nil, fmt.Errorf("not an integer")
			}
			i = n
		default:
			return nil, fmt.Errorf("not an integer")
		}
		if in.Min != nil && float64(i) < *in.Min || in.Max != nil && float64(i) > *in.Max {
			return nil, fmt.Errorf("out of range")
		}
		out = i
	case InputBoolean:
		switch x := v.(type) {
		case bool:
			out = x
		case string:
			b, err := strconv.ParseBool(strings.TrimSpace(x))
			if err != nil {
				return nil, fmt.Errorf("not a boolean")
			}
			out = b
		default:
			return nil, fmt.Errorf("not a boolean")
		}
	case InputTimeout:
		var d time.Duration
		switch x := v.(type) {
		case string:
			p, err := time.ParseDuration(strings.TrimSpace(x))
			if err != nil {
				return nil, fmt.Errorf("not a duration")
			}
			d = p
		case int, int64, float64, json.Number:
			n, err := strconv.ParseFloat(expr.String(x), 64)
			if err != nil {
				return nil, fmt.Errorf("not a duration")
			}
			d = time.Duration(n * float64(time.Second))
		default:
			return nil, fmt.Errorf("not a duration")
		}
		if d < 0 {
			return nil, fmt.Errorf("negative duration")
		}
		if in.Min != nil && d.Seconds() < *in.Min || in.Max != nil && d.Seconds() > *in.Max {
			return nil, fmt.Errorf("out of range")
		}
		out = d.String()
	default:
		s, err := asString(v)
		if err != nil {
			return nil, err
		}
		s = strings.TrimSpace(s)
		switch in.Type {
		case InputIP:
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("not an IP address")
			}
			s = a.String()
		case InputSubnet:
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("not a subnet (CIDR)")
			}
			s = p.Masked().String()
		case InputInterface:
			if !ifacePattern.MatchString(s) {
				return nil, fmt.Errorf("not an interface name")
			}
		case InputFile:
			if s == "" || strings.ContainsRune(s, 0) || strings.HasPrefix(s, "/") {
				return nil, fmt.Errorf("file must be a relative path in the file store")
			}
			for _, seg := range strings.Split(s, "/") {
				if seg == ".." {
					return nil, fmt.Errorf("file path must not contain '..'")
				}
			}
		case InputDevice, InputDeviceGroup, InputSecret:
			if !refPattern.MatchString(s) {
				return nil, fmt.Errorf("not a valid %s reference", in.Type)
			}
		case InputText:
			if len(s) > 64<<10 {
				return nil, fmt.Errorf("too long")
			}
			if in.Min != nil && float64(len(s)) < *in.Min || in.Max != nil && float64(len(s)) > *in.Max {
				return nil, fmt.Errorf("length out of range")
			}
			if in.Pattern != "" {
				re, err := regexp.Compile(in.Pattern)
				if err != nil || !re.MatchString(s) {
					return nil, fmt.Errorf("does not match pattern")
				}
			}
		}
		out = s
	}
	if len(in.Enum) > 0 {
		found := false
		for _, e := range in.Enum {
			if expr.String(e) == expr.String(out) {
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("not one of the allowed values")
		}
	}
	return out, nil
}
