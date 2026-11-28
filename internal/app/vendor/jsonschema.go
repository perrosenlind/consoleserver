package vendor

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// schema is a JSON Schema (2020-12) subset sufficient for profile files:
// type, properties, required, additionalProperties (bool|schema), items,
// enum, const, pattern, minLength, maxLength, minItems, maxItems, uniqueItems,
// minimum, maximum, $ref (local "#/$defs/..."), $defs, oneOf/anyOf (basic).
// Annotation keywords ($schema, $id, title, description, examples, default) are ignored.
type schema struct {
	Ref                  string             `json:"$ref"`
	Defs                 map[string]*schema `json:"$defs"`
	Type                 typeList           `json:"type"`
	Properties           map[string]*schema `json:"properties"`
	Required             []string           `json:"required"`
	AdditionalProperties *boolOrSchema      `json:"additionalProperties"`
	Items                *schema            `json:"items"`
	Enum                 []any              `json:"enum"`
	Const                any                `json:"const"`
	Pattern              string             `json:"pattern"`
	MinLength            *int               `json:"minLength"`
	MaxLength            *int               `json:"maxLength"`
	MinItems             *int               `json:"minItems"`
	MaxItems             *int               `json:"maxItems"`
	UniqueItems          bool               `json:"uniqueItems"`
	Minimum              *float64           `json:"minimum"`
	Maximum              *float64           `json:"maximum"`
	AnyOf                []*schema          `json:"anyOf"`
	OneOf                []*schema          `json:"oneOf"`

	patternRe *regexp.Regexp
	root      *schema
}

type typeList []string

func (t *typeList) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*t = typeList{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return fmt.Errorf("type: %w", err)
	}
	*t = many
	return nil
}

type boolOrSchema struct {
	Bool   *bool
	Schema *schema
}

func (b *boolOrSchema) UnmarshalJSON(data []byte) error {
	var v bool
	if err := json.Unmarshal(data, &v); err == nil {
		b.Bool = &v
		return nil
	}
	b.Schema = new(schema)
	return json.Unmarshal(data, b.Schema)
}

// compileSchema parses a JSON Schema document.
func compileSchema(data []byte) (*schema, error) {
	var s schema
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse schema: %w", err)
	}
	if err := s.prepare(&s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (s *schema) prepare(root *schema) error {
	if s == nil {
		return nil
	}
	s.root = root
	if s.Pattern != "" {
		re, err := regexp.Compile(s.Pattern)
		if err != nil {
			return fmt.Errorf("schema pattern %q: %w", s.Pattern, err)
		}
		s.patternRe = re
	}
	if s.Ref != "" {
		if !strings.HasPrefix(s.Ref, "#/$defs/") {
			return fmt.Errorf("unsupported $ref %q", s.Ref)
		}
		if _, ok := root.Defs[strings.TrimPrefix(s.Ref, "#/$defs/")]; !ok {
			return fmt.Errorf("unresolved $ref %q", s.Ref)
		}
	}
	for _, c := range s.Defs {
		if err := c.prepare(root); err != nil {
			return err
		}
	}
	for _, c := range s.Properties {
		if err := c.prepare(root); err != nil {
			return err
		}
	}
	if s.AdditionalProperties != nil {
		if err := s.AdditionalProperties.Schema.prepare(root); err != nil {
			return err
		}
	}
	if err := s.Items.prepare(root); err != nil {
		return err
	}
	for _, c := range append(append([]*schema(nil), s.AnyOf...), s.OneOf...) {
		if err := c.prepare(root); err != nil {
			return err
		}
	}
	return nil
}

// SchemaError is one validation failure at a JSON pointer.
type SchemaError struct {
	Path    string
	Message string
}

func (e SchemaError) Error() string { return e.Path + ": " + e.Message }

// validate checks v (as decoded by encoding/json or yaml.v3 into any) and
// returns at most maxErrs errors.
func (s *schema) validate(v any) []SchemaError {
	var errs []SchemaError
	s.check(normalizeValue(v), "", &errs)
	return errs
}

const maxSchemaErrors = 50

func (s *schema) check(v any, path string, errs *[]SchemaError) {
	if len(*errs) >= maxSchemaErrors {
		return
	}
	fail := func(format string, a ...any) {
		p := path
		if p == "" {
			p = "/"
		}
		*errs = append(*errs, SchemaError{Path: p, Message: fmt.Sprintf(format, a...)})
	}
	if s.Ref != "" {
		s.root.Defs[strings.TrimPrefix(s.Ref, "#/$defs/")].check(v, path, errs)
	}
	if len(s.Type) > 0 {
		ok := false
		for _, t := range s.Type {
			if typeMatches(t, v) {
				ok = true
				break
			}
		}
		if !ok {
			fail("expected %s, got %s", strings.Join(s.Type, "|"), typeName(v))
			return
		}
	}
	if len(s.Enum) > 0 {
		found := false
		for _, e := range s.Enum {
			if equalJSON(normalizeValue(e), v) {
				found = true
				break
			}
		}
		if !found {
			fail("value %v not in enum %v", v, s.Enum)
		}
	}
	if s.Const != nil && !equalJSON(normalizeValue(s.Const), v) {
		fail("value %v != const %v", v, s.Const)
	}
	if len(s.AnyOf) > 0 {
		ok := false
		for _, c := range s.AnyOf {
			var sub []SchemaError
			c.check(v, path, &sub)
			if len(sub) == 0 {
				ok = true
				break
			}
		}
		if !ok {
			fail("does not match any of anyOf")
		}
	}
	if len(s.OneOf) > 0 {
		n := 0
		for _, c := range s.OneOf {
			var sub []SchemaError
			c.check(v, path, &sub)
			if len(sub) == 0 {
				n++
			}
		}
		if n != 1 {
			fail("matches %d of oneOf (want exactly 1)", n)
		}
	}
	switch x := v.(type) {
	case string:
		n := len([]rune(x))
		if s.MinLength != nil && n < *s.MinLength {
			fail("string shorter than %d", *s.MinLength)
		}
		if s.MaxLength != nil && n > *s.MaxLength {
			fail("string longer than %d", *s.MaxLength)
		}
		if s.patternRe != nil && !s.patternRe.MatchString(x) {
			fail("%q does not match pattern %q", x, s.Pattern)
		}
	case float64:
		if s.Minimum != nil && x < *s.Minimum {
			fail("%v < minimum %v", x, *s.Minimum)
		}
		if s.Maximum != nil && x > *s.Maximum {
			fail("%v > maximum %v", x, *s.Maximum)
		}
	case []any:
		if s.MinItems != nil && len(x) < *s.MinItems {
			fail("fewer than %d items", *s.MinItems)
		}
		if s.MaxItems != nil && len(x) > *s.MaxItems {
			fail("more than %d items", *s.MaxItems)
		}
		if s.UniqueItems {
			for i := range x {
				for j := i + 1; j < len(x); j++ {
					if equalJSON(x[i], x[j]) {
						fail("items %d and %d are equal", i, j)
					}
				}
			}
		}
		if s.Items != nil {
			for i, it := range x {
				s.Items.check(it, path+"/"+strconv.Itoa(i), errs)
			}
		}
	case map[string]any:
		for _, r := range s.Required {
			if _, ok := x[r]; !ok {
				fail("missing required property %q", r)
			}
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := path + "/" + escapePointer(k)
			if ps, ok := s.Properties[k]; ok {
				ps.check(x[k], child, errs)
				continue
			}
			if s.AdditionalProperties == nil {
				continue
			}
			if s.AdditionalProperties.Bool != nil {
				if !*s.AdditionalProperties.Bool {
					fail("unknown property %q", k)
				}
				continue
			}
			s.AdditionalProperties.Schema.check(x[k], child, errs)
		}
	}
}

func escapePointer(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

func typeMatches(t string, v any) bool {
	switch t {
	case "null":
		return v == nil
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "number":
		_, ok := v.(float64)
		return ok
	case "integer":
		f, ok := v.(float64)
		return ok && f == math.Trunc(f)
	case "array":
		_, ok := v.([]any)
		return ok
	case "object":
		_, ok := v.(map[string]any)
		return ok
	}
	return false
}

func typeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case float64:
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return fmt.Sprintf("%T", v)
}

// normalizeValue converts yaml.v3 / json decoded values to the JSON data model.
func normalizeValue(v any) any {
	switch x := v.(type) {
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case uint64:
		return float64(x)
	case float32:
		return float64(x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = normalizeValue(x[i])
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = normalizeValue(e)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[fmt.Sprint(k)] = normalizeValue(e)
		}
		return out
	}
	return v
}

func equalJSON(a, b any) bool {
	ab, err1 := json.Marshal(a)
	bb, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && string(ab) == string(bb)
}
