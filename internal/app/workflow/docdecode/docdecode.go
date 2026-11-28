// Package docdecode decodes JSON or YAML documents into Go structs using the
// JSON field names, so one set of `json:"..."` tags serves both formats.
package docdecode

import (
	"bytes"
	"encoding/json"
	"fmt"

	"gopkg.in/yaml.v3"
)

// MaxDocumentSize bounds accepted documents (1 MiB).
const MaxDocumentSize = 1 << 20

// Decode decodes data (JSON, or YAML when it does not start with '{') into v.
// Unknown fields are rejected.
func Decode(data []byte, v any) error {
	if len(data) > MaxDocumentSize {
		return fmt.Errorf("document larger than %d bytes", MaxDocumentSize)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("empty document")
	}
	if trimmed[0] != '{' {
		var doc any
		if err := yaml.Unmarshal(trimmed, &doc); err != nil {
			return fmt.Errorf("yaml: %w", err)
		}
		conv, err := toJSONCompatible(doc, 0)
		if err != nil {
			return err
		}
		if trimmed, err = json.Marshal(conv); err != nil {
			return fmt.Errorf("yaml: %w", err)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	if dec.More() {
		return fmt.Errorf("decode: trailing data")
	}
	return nil
}

const maxDepth = 64

func toJSONCompatible(v any, depth int) (any, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("yaml: nesting deeper than %d", maxDepth)
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			c, err := toJSONCompatible(e, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = c
		}
		return out, nil
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			c, err := toJSONCompatible(e, depth+1)
			if err != nil {
				return nil, err
			}
			out[fmt.Sprint(k)] = c
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			c, err := toJSONCompatible(e, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = c
		}
		return out, nil
	}
	return v, nil
}

// Normalize converts json.Number values produced by Decode (with UseNumber)
// inside generic values into int64 or float64.
func Normalize(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		if f, err := x.Float64(); err == nil {
			return f
		}
		return x.String()
	case map[string]any:
		for k, e := range x {
			x[k] = Normalize(e)
		}
		return x
	case []any:
		for i, e := range x {
			x[i] = Normalize(e)
		}
		return x
	}
	return v
}
