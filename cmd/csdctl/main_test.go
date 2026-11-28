package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	cases := []struct {
		args []string
		code int
		out  string
	}{
		{nil, 2, ""},
		{[]string{"version"}, 0, "csdctl"},
		{[]string{"help"}, 0, "commands"},
		{[]string{"nope"}, 2, ""},
		{[]string{"pki", "list", "--state-dir", t.TempDir()}, 1, ""},
		{[]string{"bundle", "help"}, 0, ""},
	}
	for _, c := range cases {
		var out, errb bytes.Buffer
		if code := run(c.args, &out, &errb); code != c.code || !strings.Contains(out.String(), c.out) {
			t.Errorf("%v: %d %q %q", c.args, code, out.String(), errb.String())
		}
	}
}
