package diff

import (
	"reflect"
	"strings"
	"testing"
)

func TestTokenize(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"set ip 192.0.2.1", []string{"set", " ", "ip", " ", "192", ".", "0", ".", "2", ".", "1"}},
		{"  a_b--c", []string{"  ", "a_b", "-", "-", "c"}},
		{"héllo wörld", []string{"héllo", " ", "wörld"}},
		{"\xff\xfe", []string{"\xff", "\xfe"}},
	}
	for _, tt := range tests {
		if got := tokenize(tt.in); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("tokenize(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestClassOf(t *testing.T) {
	tests := map[rune]tokClass{'a': tokWord, '9': tokWord, '_': tokWord, 'é': tokWord, ' ': tokSpace, '\t': tokSpace, '.': tokPunct, '"': tokPunct}
	for r, want := range tests {
		if got := classOf(r); got != want {
			t.Errorf("classOf(%q) = %v, want %v", r, got, want)
		}
	}
}

func TestLineSpans(t *testing.T) {
	tests := []struct {
		name     string
		l, r     string
		ignoreWS bool
		wantL    []Span
		wantR    []Span
	}{
		{"octet change", "ip 192.0.2.1", "ip 192.0.2.10",
			false,
			[]Span{{OpEqual, "ip 192.0.2."}, {OpRemove, "1"}},
			[]Span{{OpEqual, "ip 192.0.2."}, {OpAdd, "10"}}},
		{"word inserted", "description Lab", "description Lab ports", false,
			[]Span{{OpEqual, "description Lab"}},
			[]Span{{OpEqual, "description Lab"}, {OpAdd, " ports"}}},
		{"whitespace only, strict", "a  b", "a b", false,
			[]Span{{OpEqual, "a"}, {OpRemove, "  "}, {OpEqual, "b"}},
			[]Span{{OpEqual, "a"}, {OpAdd, " "}, {OpEqual, "b"}}},
		{"whitespace only, ignored", "a  b", "a b", true,
			[]Span{{OpEqual, "a  b"}},
			[]Span{{OpEqual, "a b"}}},
		{"empty left", "", "x", false, nil, []Span{{OpAdd, "x"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, r := lineSpans(tt.l, tt.r, tt.ignoreWS)
			if !reflect.DeepEqual(l, tt.wantL) || !reflect.DeepEqual(r, tt.wantR) {
				t.Fatalf("got L=%+v R=%+v", l, r)
			}
		})
	}
}

func TestLineSpansLongLine(t *testing.T) {
	long := strings.Repeat("x", maxSpanLine+1)
	l, r := lineSpans(long, "y", false)
	if !reflect.DeepEqual(l, []Span{{OpRemove, long}}) || !reflect.DeepEqual(r, []Span{{OpAdd, "y"}}) {
		t.Fatal("long line not collapsed to whole spans")
	}
	l, r = lineSpans("", long, false)
	if l != nil || len(r) != 1 {
		t.Fatalf("got %v %v", l, r)
	}
}

func TestAppendSpan(t *testing.T) {
	var s []Span
	s = appendSpan(s, OpEqual, "a")
	s = appendSpan(s, OpEqual, "b")
	s = appendSpan(s, OpAdd, "c")
	if !reflect.DeepEqual(s, []Span{{OpEqual, "ab"}, {OpAdd, "c"}}) {
		t.Fatalf("%+v", s)
	}
}

func TestWholeSpan(t *testing.T) {
	if wholeSpan(OpAdd, "") != nil {
		t.Fatal("empty should be nil")
	}
	if !reflect.DeepEqual(wholeSpan(OpAdd, "x"), []Span{{OpAdd, "x"}}) {
		t.Fatal("whole span")
	}
}
