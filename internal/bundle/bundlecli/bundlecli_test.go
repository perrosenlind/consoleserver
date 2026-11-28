package bundlecli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func run(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	c := Run(args, &o, &e)
	return c, o.String(), e.String()
}

func TestHelpAndUnknown(t *testing.T) {
	if c, _, e := run(); c != 2 || !strings.Contains(e, "usage") {
		t.Fatalf("no args: %d %s", c, e)
	}
	if c, _, _ := run("help"); c != 0 {
		t.Fatal("help")
	}
	if c, _, _ := run("bogus"); c != 2 {
		t.Fatal("unknown")
	}
	for _, cmd := range []string{"keygen", "sign", "verify", "inspect"} {
		if c, _, _ := run(cmd, "-h"); c != 0 {
			t.Fatalf("%s -h = %d", cmd, c)
		}
		if c, _, _ := run(cmd, "--bogus-flag"); c != 2 {
			t.Fatalf("%s bad flag = %d", cmd, c)
		}
	}
}

func TestEndToEnd(t *testing.T) {
	dir := t.TempDir()
	prefix := filepath.Join(dir, "k")
	if c, o, e := run("keygen", "--out", prefix); c != 0 || !strings.Contains(o, "key id") {
		t.Fatalf("keygen: %d %s %s", c, o, e)
	}
	if c, _, e := run("keygen", "--out", prefix); c != 1 || !strings.Contains(e, "exists") {
		t.Fatalf("keygen exists: %d %s", c, e)
	}
	if c, _, _ := run("keygen", "--out", prefix, "--force"); c != 0 {
		t.Fatal("keygen force")
	}
	if c, _, _ := run("keygen", "extra"); c != 2 {
		t.Fatal("keygen extra args")
	}
	if c, _, _ := run("keygen", "--out", filepath.Join(dir, "nodir", "k")); c != 1 {
		t.Fatal("keygen bad dir")
	}
	st, _ := os.Stat(prefix + ".key")
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", st.Mode())
	}

	payload := filepath.Join(dir, "p")
	os.MkdirAll(filepath.Join(payload, "payload"), 0o755)
	os.WriteFile(filepath.Join(payload, "payload", "core.tar.gz"), []byte("core-bytes"), 0o644)
	man := filepath.Join(dir, "m.json")
	os.WriteFile(man, []byte(`{"version":"1.2.0","created_at":"2026-11-20T10:00:00Z","release_notes":"Fixes.","min_from_version":"1.0.0",
	"targets":[{"kind":"core","arch":"linux/arm64","path":"payload/core.tar.gz"}]}`), 0o644)
	out := filepath.Join(dir, "b.csdb")
	if c, o, e := run("sign", "--key", prefix+".key", "--manifest", man, "--dir", payload, "--out", out); c != 0 {
		t.Fatalf("sign: %d %s %s", c, o, e)
	}
	if c, _, _ := run("sign"); c != 2 {
		t.Fatal("sign missing flags")
	}
	if c, _, _ := run("sign", "--key", filepath.Join(dir, "none"), "--manifest", man, "--out", out); c != 1 {
		t.Fatal("sign missing key")
	}
	if c, _, _ := run("sign", "--key", man, "--manifest", man, "--out", out); c != 1 {
		t.Fatal("sign bad key")
	}
	if c, _, _ := run("sign", "--key", prefix+".key", "--manifest", filepath.Join(dir, "none"), "--out", out); c != 1 {
		t.Fatal("sign missing manifest")
	}
	badMan := filepath.Join(dir, "bad.json")
	os.WriteFile(badMan, []byte(`{"nope":1}`), 0o644)
	if c, _, _ := run("sign", "--key", prefix+".key", "--manifest", badMan, "--out", out); c != 1 {
		t.Fatal("sign bad manifest")
	}
	if c, _, _ := run("sign", "--key", prefix+".key", "--manifest", man, "--dir", dir, "--out", filepath.Join(dir, "x.csdb")); c != 1 {
		t.Fatal("sign missing payload")
	}
	if c, _, _ := run("sign", "--key", prefix+".key", "--manifest", man, "--dir", payload, "--out", filepath.Join(dir, "nodir", "x")); c != 1 {
		t.Fatal("sign bad out dir")
	}

	trust := filepath.Join(dir, "trust")
	if c, _, e := run("verify", "--trust-dir", trust, out); c != 1 || !strings.Contains(e, "not trusted") {
		t.Fatalf("verify untrusted: %d %s", c, e)
	}
	if c, o, e := run("verify", "--trust-dir", trust, "--pub", prefix+".pub", out); c != 0 || !strings.Contains(o, "OK") {
		t.Fatalf("verify: %d %s %s", c, o, e)
	}
	if c, _, _ := run("verify", "--trust-dir", trust, "--pub", filepath.Join(dir, "none"), out); c != 1 {
		t.Fatal("verify missing pub")
	}
	if c, _, _ := run("verify", "--trust-dir", trust, "--pub", man, out); c != 1 {
		t.Fatal("verify bad pub")
	}
	os.MkdirAll(trust, 0o755)
	os.WriteFile(filepath.Join(trust, "bad.pub"), []byte("junk"), 0o644)
	if c, _, _ := run("verify", "--trust-dir", trust, out); c != 1 {
		t.Fatal("verify bad trust dir")
	}
	if c, _, _ := run("verify"); c != 2 {
		t.Fatal("verify no args")
	}

	if c, o, _ := run("inspect", out); c != 0 || !strings.Contains(o, "UNVERIFIED") || !strings.Contains(o, "linux/arm64") || !strings.Contains(o, "Fixes.") || !strings.Contains(o, "min from") {
		t.Fatalf("inspect: %d %s", c, o)
	}
	if c, o, _ := run("inspect", "--json", out); c != 0 || !strings.Contains(o, `"format_version": 1`) {
		t.Fatalf("inspect json: %d %s", c, o)
	}
	if c, _, _ := run("inspect"); c != 2 {
		t.Fatal("inspect no args")
	}
	if c, _, _ := run("inspect", filepath.Join(dir, "none")); c != 1 {
		t.Fatal("inspect missing")
	}
	if c, _, _ := run("inspect", man); c != 1 {
		t.Fatal("inspect not a bundle")
	}
}

func TestMultiFlag(t *testing.T) {
	var m multiFlag
	m.Set("a")
	m.Set("b")
	if m.String() != "a,b" {
		t.Fatal(m.String())
	}
}
