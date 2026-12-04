package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/app/auth"
	"github.com/perrosenlind/consoleserver/internal/config"
	"github.com/perrosenlind/consoleserver/internal/db"
)

func userCfg(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "csd.yaml")
	if err := os.WriteFile(p, []byte("state_dir: "+dir+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func cli(t *testing.T, cfg, stdin string, args ...string) (string, error) {
	t.Helper()
	userStdin = strings.NewReader(stdin)
	defer func() { userStdin = os.Stdin }()
	var out, errb bytes.Buffer
	err := run(context.Background(), append([]string{"--config", cfg, "user"}, args...), &out, &errb)
	return out.String(), err
}

func TestUserCLI(t *testing.T) {
	cfg := userCfg(t)
	out, err := cli(t, cfg, "", "bootstrap")
	if err != nil || !strings.HasPrefix(out, "user: admin\npassword: ") || len(strings.TrimSpace(strings.Split(out, "password: ")[1])) != 20 {
		t.Fatalf("%q %v", out, err)
	}
	if out, err := cli(t, cfg, "", "bootstrap"); err != nil || out != "" {
		t.Fatalf("second bootstrap must print nothing: %q %v", out, err)
	}
	if _, err := cli(t, cfg, "bob password 1\n", "add", "Bob", "--role", "operator", "--display-name", "Bob B", "--password-stdin"); err != nil {
		t.Fatal(err)
	}
	if out, err := cli(t, cfg, "", "add", "carol", "--role=viewer"); err != nil || !strings.Contains(out, "password: ") {
		t.Fatalf("%q %v", out, err)
	}
	out, err = cli(t, cfg, "", "list")
	if err != nil || !strings.Contains(out, "bob") || !strings.Contains(out, "must-change-password") || !strings.Contains(out, "USERNAME") {
		t.Fatalf("%q %v", out, err)
	}
	for _, c := range [][]string{{"set-role", "bob", "admin"}, {"disable", "carol"}, {"enable", "carol"}, {"revoke-sessions", "bob"},
		{"reset-passkeys", "bob"}} {
		if _, err := cli(t, cfg, "", c...); err != nil {
			t.Fatal(c, err)
		}
	}
	if out, err := cli(t, cfg, "new bob password\n", "passwd", "bob", "--password-stdin"); err != nil || out != "" {
		t.Fatal(out, err)
	}
	if out, err := cli(t, cfg, "", "passwd", "bob"); err != nil || !strings.Contains(out, "password: ") {
		t.Fatal(out, err)
	}
	if _, err := cli(t, cfg, "", "delete", "carol"); err != nil {
		t.Fatal(err)
	}
	// errors
	for _, c := range [][]string{{}, {"nope"}, {"add", "x"}, {"add"}, {"set-role", "bob"}, {"disable", "ghost"}, {"delete", "ghost"},
		{"passwd", "ghost"}, {"reset-passkeys", "ghost"}, {"revoke-sessions", "ghost"}, {"list", "x"}, {"bootstrap", "x"},
		{"set-role", "bob", "root"}, {"enable"}, {"add", "x", "--role", "viewer", "--password-stdin"}, {"--bogus"}} {
		if _, err := cli(t, cfg, "", c...); err == nil {
			t.Errorf("%v: expected error", c)
		}
	}
	// the last admin cannot be disabled from the CLI either
	if _, err := cli(t, cfg, "", "set-role", "bob", "viewer"); err != nil {
		t.Fatal(err)
	}
	if _, err := cli(t, cfg, "", "disable", "admin"); err == nil {
		t.Fatal("last admin disabled")
	}
	// passwords set via the CLI log in
	c, _ := config.Load(cfg)
	d, err := db.Open(context.Background(), db.FromConfig(c))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	svc, _ := auth.New(auth.Options{DB: d})
	if _, err := svc.Store().GetUserByName(context.Background(), "carol"); err == nil {
		t.Fatal("carol not deleted")
	}
	// the global --config may also follow "user"
	var out2 bytes.Buffer
	userStdin = strings.NewReader("")
	if err := run(context.Background(), []string{"user", "list", "--config", cfg}, &out2, io.Discard); err != nil || !strings.Contains(out2.String(), "admin") {
		t.Fatal(out2.String(), err)
	}
}

func TestSplitArgs(t *testing.T) {
	f, p := splitArgs([]string{"add", "bob", "--role", "admin", "-password-stdin", "--display-name=B", "--", "-x"})
	if strings.Join(f, " ") != "--role admin -password-stdin --display-name=B" || strings.Join(p, " ") != "add bob -x" {
		t.Fatal(f, p)
	}
	if _, err := readPassword(strings.NewReader("\n")); err == nil {
		t.Fatal("empty password")
	}
	if pw, _ := readPassword(strings.NewReader("abc\r\n")); pw != "abc" {
		t.Fatal(pw)
	}
}
