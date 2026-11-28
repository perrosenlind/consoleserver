package diff

import (
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestUnified(t *testing.T) {
	tests := []struct {
		name string
		l, r string
		opt  Options
		want string
	}{
		{"identical", "a\n", "a\n", Options{Context: 3}, ""},
		{"two hunks ctx1", "a\nb\nc\nd\ne\nf\ng\n", "a\nb\nX\nd\ne\nf\ng\nh\n",
			Options{Context: 1, LeftLabel: "L", RightLabel: "R"},
			"--- L\n+++ R\n@@ -2,3 +2,3 @@\n b\n-c\n+X\n d\n@@ -7 +7,2 @@\n g\n+h\n"},
		{"merged hunk ctx3", "a\nb\nc\nd\ne\nf\ng\n", "a\nb\nX\nd\ne\nf\ng\nh\n", Options{Context: 3},
			"--- left\n+++ right\n@@ -1,7 +1,8 @@\n a\n b\n-c\n+X\n d\n e\n f\n g\n+h\n"},
		{"delete all ctx0", "a\n", "", Options{Context: 0},
			"--- left\n+++ right\n@@ -1 +0,0 @@\n-a\n"},
		{"insert into empty", "", "a\nb\n", Options{Context: 0},
			"--- left\n+++ right\n@@ -0,0 +1,2 @@\n+a\n+b\n"},
		{"ignored comments only -> identical", "# x\na\n", "# y\na\n", Options{Context: 3, IgnoreComments: true}, ""},
		{"ignored lines inside hunk", "# x\na\n", "# y\nb\n", Options{Context: 3, IgnoreComments: true},
			"--- left\n+++ right\n@@ -1,2 +1,2 @@\n-# x\n+# y\n-a\n+b\n"},
		{"ignore whitespace", "a  b\nc\n", "a b\nd\n", Options{Context: 1, IgnoreWhitespace: true},
			"--- left\n+++ right\n@@ -1,2 +1,2 @@\n a  b\n-c\n+d\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := Unified(tt.l, tt.r, tt.opt)
			if err != nil {
				t.Fatal(err)
			}
			if res.Text != tt.want {
				t.Fatalf("got:\n%s\nwant:\n%s", res.Text, tt.want)
			}
			if res.Identical != (tt.want == "") {
				t.Fatalf("identical = %v", res.Identical)
			}
		})
	}
}

func TestUnifiedFixtureStats(t *testing.T) {
	a, b := fixture(t, "fortigate-a.conf"), fixture(t, "fortigate-b.conf")
	res, err := Unified(a, b, Options{Context: DefaultContext, IgnoreComments: true, Vendor: "fortinet"})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats != (Stats{Equal: 23, Modified: 2, Added: 5, Ignored: 7}) {
		t.Fatalf("stats %+v", res.Stats)
	}
	if !strings.HasPrefix(res.Text, "--- left\n+++ right\n@@ ") || !strings.Contains(res.Text, "+        set gateway 198.51.100.254\n") {
		t.Fatalf("unexpected text:\n%s", res.Text)
	}
	// Comment changes at the top are outside any hunk (they don't start one).
	if strings.Contains(res.Text, "#config-version") {
		t.Fatalf("ignored header comments should not appear:\n%s", res.Text)
	}
}

func TestUnifiedErrors(t *testing.T) {
	tests := []struct {
		name string
		opt  Options
		l    string
		code contracts.ErrorCode
	}{
		{"negative context", Options{Context: -1}, "a", contracts.ErrInvalid},
		{"huge context", Options{Context: MaxContext + 1}, "a", contracts.ErrInvalid},
		{"too big", Options{MaxBytes: 1}, "ab", contracts.ErrResourceLimit},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Unified(tt.l, "", tt.opt); errCode(err) != tt.code {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestHunkRange(t *testing.T) {
	tests := []struct {
		before, count int
		want          string
	}{
		{0, 0, "0,0"}, {0, 1, "1"}, {4, 0, "4,0"}, {4, 3, "5,3"},
	}
	for _, tt := range tests {
		if got := hunkRange(tt.before, tt.count); got != tt.want {
			t.Errorf("hunkRange(%d,%d) = %q, want %q", tt.before, tt.count, got, tt.want)
		}
	}
}
