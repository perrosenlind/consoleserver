package docdecode

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

type doc struct {
	Name  string         `json:"name"`
	Count int            `json:"count"`
	Extra map[string]any `json:"extra,omitempty"`
}

func TestDecode(t *testing.T) {
	cases := []struct {
		name, in string
		want     doc
		err      string
	}{
		{"json", `{"name":"a","count":2}`, doc{Name: "a", Count: 2}, ""},
		{"yaml", "name: a\ncount: 2\nextra:\n  k: [1, x]\n", doc{Name: "a", Count: 2, Extra: map[string]any{"k": []any{json.Number("1"), "x"}}}, ""},
		{"yaml int keys", "name: a\nextra:\n  1: one\n", doc{Name: "a", Extra: map[string]any{"1": "one"}}, ""},
		{"unknown", `{"name":"a","bogus":1}`, doc{}, "unknown field"},
		{"empty", "  ", doc{}, "empty"},
		{"bad yaml", "name: [", doc{}, "yaml"},
		{"trailing", `{"name":"a"} {"name":"b"}`, doc{}, "trailing"},
		{"bad json", `{"name":}`, doc{}, "decode"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var d doc
			err := Decode([]byte(c.in), &d)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("err=%v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(d, c.want) {
				t.Fatalf("%#v", d)
			}
		})
	}
	if err := Decode(make([]byte, MaxDocumentSize+1), &doc{}); err == nil {
		t.Fatal("size limit")
	}
	deep := strings.Repeat("[", 70) + strings.Repeat("]", 70)
	if err := Decode([]byte("extra: {k: "+deep+"}"), &doc{}); err == nil {
		t.Fatal("depth limit")
	}
	if err := Decode([]byte("extra: {1: "+deep+"}"), &doc{}); err == nil {
		t.Fatal("depth limit any-keys")
	}
}

func TestToJSONCompatibleAnyMap(t *testing.T) {
	got, err := toJSONCompatible(map[any]any{1: []any{map[any]any{"a": 2}}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"1": []any{map[string]any{"a": 2}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%#v", got)
	}
}

func TestNormalize(t *testing.T) {
	in := map[string]any{"a": json.Number("1"), "b": []any{json.Number("1.5"), json.Number("1e999")}, "c": "s"}
	got := Normalize(in)
	want := map[string]any{"a": int64(1), "b": []any{1.5, "1e999"}, "c": "s"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%#v", got)
	}
}
