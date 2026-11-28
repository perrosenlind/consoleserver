package ptyhost

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLookupPasswd(t *testing.T) {
	p := filepath.Join(t.TempDir(), "passwd")
	content := "# comment\n\nroot:x:0:0:root:/root:/bin/bash\ncsd-shell:x:998:998:csd:/var/lib/csd-shell:/bin/bash\nbad:x:zz:1::/:/bin/sh\nshort:x:1\n"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	a, err := lookupPasswd(p, "csd-shell")
	if err != nil || a.UID != 998 || a.GID != 998 || a.Home != "/var/lib/csd-shell" || a.Shell != "/bin/bash" {
		t.Fatalf("%+v %v", a, err)
	}
	if a, err := lookupPasswd(p, "root"); err != nil || a.UID != 0 {
		t.Fatal("root")
	}
	if _, err := lookupPasswd(p, "bad"); err == nil {
		t.Fatal("malformed accepted")
	}
	if _, err := lookupPasswd(p, "nobody-here"); !errors.Is(err, ErrUserDenied) {
		t.Fatal(err)
	}
	if _, err := lookupPasswd(filepath.Join(t.TempDir(), "x"), "a"); err == nil {
		t.Fatal("missing file")
	}
}

func TestSanitizeEnv(t *testing.T) {
	out, err := sanitizeEnv([]string{"LANG=C.UTF-8", "LD_PRELOAD=/x.so", "PATH=/evil", "COLORTERM=truecolor", "HOME=/x", "EMPTY="})
	if err != nil || len(out) != 3 || out[0] != "LANG=C.UTF-8" || out[1] != "COLORTERM=truecolor" || out[2] != "EMPTY=" {
		t.Fatalf("%v %v", out, err)
	}
	for _, bad := range [][]string{{"NOEQUALS"}, {"=v"}, {"A B=c"}, make([]string, 65)} {
		if _, err := sanitizeEnv(bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("%v accepted", bad)
		}
	}
}
