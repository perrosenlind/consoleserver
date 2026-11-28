package vendor

import (
	"encoding/json"
	"strings"
	"testing"
)

func mustSchema(t *testing.T, src string) *schema {
	t.Helper()
	s, err := compileSchema([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSchemaKeywords(t *testing.T) {
	s := mustSchema(t, `{
	  "type": "object",
	  "required": ["name"],
	  "additionalProperties": false,
	  "properties": {
	    "name": {"type": "string", "minLength": 2, "maxLength": 5, "pattern": "^[a-z]+$"},
	    "n": {"type": "integer", "minimum": 1, "maximum": 10},
	    "f": {"type": "number"},
	    "b": {"type": "boolean"},
	    "z": {"type": "null"},
	    "e": {"enum": ["x", 2]},
	    "c": {"const": "k"},
	    "list": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 2, "uniqueItems": true},
	    "ref": {"$ref": "#/$defs/id"},
	    "multi": {"type": ["string", "integer"]},
	    "any": {"anyOf": [{"type": "string"}, {"type": "integer"}]},
	    "one": {"oneOf": [{"type": "integer"}, {"type": "number"}]},
	    "open": {"type": "object", "additionalProperties": {"type": "integer"}},
	    "loose": {"type": "object"}
	  },
	  "$defs": {"id": {"type": "string", "pattern": "^id-"}}
	}`)
	cases := []struct {
		name string
		doc  string
		want string // substring of first error, "" = valid
	}{
		{"valid", `{"name":"abc","n":3,"f":1.5,"b":true,"z":null,"e":2,"c":"k","list":["a"],"ref":"id-1","multi":4,"any":"s","one":1.5,"open":{"a":1},"loose":{"x":1}}`, ""},
		{"missing required", `{}`, "missing required"},
		{"unknown property", `{"name":"ab","bogus":1}`, "unknown property"},
		{"wrong type", `{"name":1}`, "expected string"},
		{"too short", `{"name":"a"}`, "shorter"},
		{"too long", `{"name":"abcdef"}`, "longer"},
		{"pattern", `{"name":"AB"}`, "does not match pattern"},
		{"not integer", `{"name":"ab","n":1.5}`, "expected integer"},
		{"minimum", `{"name":"ab","n":0}`, "minimum"},
		{"maximum", `{"name":"ab","n":11}`, "maximum"},
		{"enum", `{"name":"ab","e":"y"}`, "not in enum"},
		{"const", `{"name":"ab","c":"q"}`, "const"},
		{"minItems", `{"name":"ab","list":[]}`, "fewer than"},
		{"maxItems", `{"name":"ab","list":["a","b","c"]}`, "more than"},
		{"unique", `{"name":"ab","list":["a","a"]}`, "equal"},
		{"item type", `{"name":"ab","list":[1]}`, "/list/0"},
		{"ref", `{"name":"ab","ref":"x"}`, "does not match pattern"},
		{"multi type", `{"name":"ab","multi":true}`, "expected string|integer"},
		{"anyOf", `{"name":"ab","any":true}`, "anyOf"},
		{"oneOf both", `{"name":"ab","one":1}`, "oneOf"},
		{"additional schema", `{"name":"ab","open":{"a":"x"}}`, "/open/a"},
		{"bool", `{"name":"ab","b":"yes"}`, "expected boolean"},
		{"null", `{"name":"ab","z":1}`, "expected null"},
		{"array type", `{"name":"ab","list":"a"}`, "expected array"},
		{"object type", `{"name":"ab","open":[]}`, "expected object"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var v any
			if err := json.Unmarshal([]byte(c.doc), &v); err != nil {
				t.Fatal(err)
			}
			errs := s.validate(v)
			if c.want == "" {
				if len(errs) != 0 {
					t.Fatalf("unexpected errors: %v", errs)
				}
				return
			}
			if len(errs) == 0 {
				t.Fatalf("expected error containing %q", c.want)
			}
			if !strings.Contains(errs[0].Error(), c.want) {
				t.Fatalf("error %q does not contain %q", errs[0].Error(), c.want)
			}
		})
	}
}

func TestSchemaRootPathAndLimit(t *testing.T) {
	s := mustSchema(t, `{"type":"array","items":{"type":"string"}}`)
	if errs := s.validate(map[string]any{}); len(errs) != 1 || errs[0].Path != "/" {
		t.Fatalf("got %v", errs)
	}
	many := make([]any, 200)
	for i := range many {
		many[i] = i
	}
	if errs := s.validate(many); len(errs) != maxSchemaErrors {
		t.Fatalf("got %d errors, want %d", len(errs), maxSchemaErrors)
	}
}

func TestCompileSchemaErrors(t *testing.T) {
	for _, src := range []string{
		`{`,
		`{"type": 5}`,
		`{"pattern": "("}`,
		`{"$ref": "http://example.com/x"}`,
		`{"$ref": "#/$defs/missing"}`,
		`{"properties": {"a": {"pattern": "["}}}`,
		`{"$defs": {"a": {"pattern": "["}}}`,
		`{"additionalProperties": {"pattern": "["}}`,
		`{"items": {"pattern": "["}}`,
		`{"anyOf": [{"pattern": "["}]}`,
	} {
		if _, err := compileSchema([]byte(src)); err == nil {
			t.Errorf("%s: expected error", src)
		}
	}
}

func TestNormalizeValue(t *testing.T) {
	in := map[string]any{
		"i": 1, "i64": int64(2), "u": uint64(3), "f32": float32(1.5),
		"l":  []any{1, "x"},
		"mm": map[any]any{1: "one"},
	}
	out := normalizeValue(in).(map[string]any)
	if out["i"] != 1.0 || out["i64"] != 2.0 || out["u"] != 3.0 || out["f32"] != 1.5 {
		t.Fatalf("numbers not normalized: %v", out)
	}
	if out["l"].([]any)[0] != 1.0 {
		t.Fatal("list not normalized")
	}
	if out["mm"].(map[string]any)["1"] != "one" {
		t.Fatal("map[any]any not normalized")
	}
	if typeName(struct{}{}) != "struct {}" || typeMatches("bogus", 1) {
		t.Fatal("typeName/typeMatches fallback")
	}
	if escapePointer("a/b~c") != "a~1b~0c" {
		t.Fatal("escapePointer")
	}
	if equalJSON(func() {}, 1) {
		t.Fatal("unmarshalable values must not be equal")
	}
}
