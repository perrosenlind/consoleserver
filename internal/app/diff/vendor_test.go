package diff

import (
	"regexp"
	"slices"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestVendors(t *testing.T) {
	v := Vendors()
	if !slices.IsSorted(v) || len(v) != len(vendorComments) {
		t.Fatalf("%v", v)
	}
	for _, name := range []string{"generic", "fortinet", "cisco", "juniper"} {
		if !slices.Contains(v, name) {
			t.Errorf("missing %s", name)
		}
	}
}

func TestCommentPatterns(t *testing.T) {
	tests := []struct {
		vendor  string
		comment []string
		normal  []string
		err     bool
	}{
		{vendor: "", comment: []string{"# x", "; x", "// x", "! x"}, normal: []string{"set a 1"}},
		{vendor: "FortiGate", comment: []string{"#config-version=x", "   # note"}, normal: []string{"config system global", "set a \"#x\""}},
		{vendor: "ios", comment: []string{"!", " ! Last change"}, normal: []string{"hostname R1", "banner motd #x#"}},
		{vendor: "junos", comment: []string{"## Last commit", "/* note */", "  /* a */  "}, normal: []string{"set system host-name r1", "/* open"}},
		{vendor: "eos", comment: []string{"!"}},
		{vendor: "routeros", comment: []string{"# jan/02/2024"}},
		{vendor: "linux", comment: []string{"#!/bin/sh"}},
		{vendor: "unknown", err: true},
	}
	for _, tt := range tests {
		t.Run(tt.vendor, func(t *testing.T) {
			pats, err := CommentPatterns(tt.vendor)
			if tt.err {
				var ce *contracts.Error
				if err == nil || !asErr(err, &ce) || ce.Code != contracts.ErrInvalid || ce.Details["vendors"] == nil {
					t.Fatalf("err = %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			res := make([]*regexp.Regexp, len(pats))
			for i, p := range pats {
				res[i] = regexp.MustCompile(p)
			}
			for _, l := range tt.comment {
				if !isComment(l, res) {
					t.Errorf("%q should be a comment", l)
				}
			}
			for _, l := range tt.normal {
				if isComment(l, res) {
					t.Errorf("%q should not be a comment", l)
				}
			}
		})
	}
}

func TestCommentPatternsReturnsCopy(t *testing.T) {
	p, _ := CommentPatterns("cisco")
	p[0] = "mutated"
	q, _ := CommentPatterns("cisco")
	if q[0] == "mutated" {
		t.Fatal("presets mutated through returned slice")
	}
}

func TestCompileComments(t *testing.T) {
	tests := []struct {
		name string
		opt  Options
		n    int
		err  bool
	}{
		{"disabled", Options{Vendor: "cisco"}, 0, false},
		{"generic default", Options{IgnoreComments: true}, 1, false},
		{"vendor plus custom", Options{IgnoreComments: true, Vendor: "juniper", CommentPatterns: []string{"^x"}}, 3, false},
		{"custom only", Options{IgnoreComments: true, CommentPatterns: []string{"^x", "^y"}}, 2, false},
		{"bad", Options{IgnoreComments: true, CommentPatterns: []string{"["}}, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := compileComments(tt.opt)
			if (err != nil) != tt.err {
				t.Fatalf("err = %v", err)
			}
			if len(got) != tt.n {
				t.Fatalf("n = %d, want %d", len(got), tt.n)
			}
		})
	}
}

func asErr(err error, target **contracts.Error) bool {
	ce, ok := err.(*contracts.Error)
	if ok {
		*target = ce
	}
	return ok
}
