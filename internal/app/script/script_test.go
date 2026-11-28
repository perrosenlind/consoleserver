package script

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var principal = contracts.Principal{Name: "anonymous", Source: contracts.SourceREST}

func newRunner(t *testing.T, cfg Config) *Runner {
	t.Helper()
	if cfg.WorkRoot == "" {
		cfg.WorkRoot = filepath.Join(t.TempDir(), "work")
	}
	r := NewRunner(cfg)
	t.Cleanup(r.Shutdown)
	return r
}

func addScript(t *testing.T, r *Runner, s Script) Script {
	t.Helper()
	if s.Name == "" {
		s.Name = "test"
	}
	if s.Language == "" {
		s.Language = LangShell
	}
	out, err := r.SaveScript(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func code(t *testing.T, err error) contracts.ErrorCode {
	t.Helper()
	var ce *contracts.Error
	if !errors.As(err, &ce) {
		t.Fatalf("not a contracts error: %v", err)
	}
	return ce.Code
}

func TestExecuteBasicsEnvStdinOutputs(t *testing.T) {
	t.Setenv("CSD_PARENT_LEAK", "leak")
	r := newRunner(t, Config{})
	s := addScript(t, r, Script{Body: `
echo "ip=$CSD_PARAM_MGMT_IP n=$CSD_PARAM_COUNT flag=$CSD_PARAM_FLAG"
echo "leak=${CSD_PARENT_LEAK:-none} home=$HOME wd=$CSD_WORKDIR pwd=$(pwd -P)"
cat
echo
echo err >&2
echo '{"result":"ok","n":2}'
`, Params: []Param{
		{Name: "mgmt_ip", Type: PIP, Required: true},
		{Name: "count", Type: PInteger, Default: 3.0},
		{Name: "flag", Type: PBoolean},
		{Name: "pw", Type: PSecret},
	}})
	run, err := r.Execute(context.Background(), s.ID, map[string]any{"mgmt_ip": "192.0.2.10", "flag": "true", "pw": "hunter2"}, principal)
	if err != nil {
		t.Fatal(err)
	}
	if run.State != RunSucceeded || run.ExitCode == nil || *run.ExitCode != 0 {
		t.Fatalf("%+v", run)
	}
	if !strings.Contains(run.Stdout, "ip=192.0.2.10 n=3 flag=true") || !strings.Contains(run.Stdout, "leak=none") {
		t.Fatal(run.Stdout)
	}
	var home, wd string
	for _, f := range strings.Fields(run.Stdout) {
		if v, ok := strings.CutPrefix(f, "home="); ok {
			home = v
		}
		if v, ok := strings.CutPrefix(f, "wd="); ok {
			wd = v
		}
	}
	if home == "" || home != wd || home == os.Getenv("HOME") {
		t.Fatalf("home=%q wd=%q", home, wd)
	}
	if _, err := os.Stat(wd); !os.IsNotExist(err) {
		t.Fatal("sandbox not removed")
	}
	// JSON stdin
	var stdin struct {
		RunID  string         `json:"run_id"`
		Params map[string]any `json:"params"`
	}
	for _, l := range strings.Split(run.Stdout, "\n") {
		if strings.HasPrefix(l, `{"params"`) {
			if err := json.Unmarshal([]byte(l), &stdin); err != nil {
				t.Fatal(err)
			}
		}
	}
	if stdin.RunID != run.ID || stdin.Params["count"] != 3.0 || stdin.Params["pw"] != "hunter2" {
		t.Fatalf("%+v", stdin)
	}
	if run.Stderr != "err\n" || run.Outputs["result"] != "ok" || run.Params["pw"] != "***" || run.Source != contracts.SourceREST {
		t.Fatalf("%+v", run)
	}
}

func TestExitCodeAndCSDOutputFile(t *testing.T) {
	r := newRunner(t, Config{})
	tests := []struct {
		name    string
		body    string
		state   RunState
		exit    int
		outputs map[string]any
		outErr  string
	}{
		{"exit 3", "echo hi; exit 3", RunFailed, 3, nil, ""},
		{"output file", `echo '{"ignored":1}'; printf '{"a":"b"}' > "$CSD_OUTPUT"`, RunSucceeded, 0, map[string]any{"a": "b"}, ""},
		{"bad output file", `echo nope > "$CSD_OUTPUT"`, RunSucceeded, 0, nil, "not a JSON object"},
		{"last line not json", "echo '{\"a\":1}'; echo done", RunSucceeded, 0, nil, ""},
		{"last line array", "echo '[1]'", RunSucceeded, 0, nil, ""},
		{"trailing blank lines", "echo '{\"a\":1}'; echo; echo", RunSucceeded, 0, map[string]any{"a": 1.0}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := addScript(t, r, Script{Body: tc.body})
			run, err := r.Execute(context.Background(), s.ID, nil, principal)
			if err != nil {
				t.Fatal(err)
			}
			if run.State != tc.state || *run.ExitCode != tc.exit {
				t.Fatalf("%+v", run)
			}
			if len(tc.outputs) != len(run.Outputs) {
				t.Fatalf("outputs %v", run.Outputs)
			}
			for k, v := range tc.outputs {
				if run.Outputs[k] != v {
					t.Fatalf("outputs %v", run.Outputs)
				}
			}
			if !strings.Contains(run.OutputError, tc.outErr) {
				t.Fatal(run.OutputError)
			}
		})
	}
}

func TestParseOutputsLarge(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "o.json")
	if err := os.WriteFile(f, make([]byte, 1<<20+10), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, e := parseOutputs(f, ""); !strings.Contains(e, "1 MiB") {
		t.Fatal(e)
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, e := parseOutputs(filepath.Join(dir, "d"), ""); !strings.Contains(e, "read") {
		t.Fatal(e)
	}
	if m, e := parseOutputs(filepath.Join(dir, "missing"), ""); m != nil || e != "" {
		t.Fatal(m, e)
	}
}

func TestOutputCaps(t *testing.T) {
	r := newRunner(t, Config{MaxOutput: 100})
	s := addScript(t, r, Script{Body: `i=0; while [ $i -lt 50 ]; do echo 0123456789; echo 0123456789 >&2; i=$((i+1)); done; echo small`})
	run, err := r.Execute(context.Background(), s.ID, nil, principal)
	if err != nil {
		t.Fatal(err)
	}
	if len(run.Stdout) != 100 || len(run.Stderr) != 100 || !run.StdoutTruncated || !run.StderrTruncated || run.State != RunSucceeded {
		t.Fatalf("%d %d %+v", len(run.Stdout), len(run.Stderr), run)
	}
	c := &cappedBuffer{max: 3}
	if n, _ := c.Write([]byte("ab")); n != 2 || c.truncated {
		t.Fatal()
	}
	_, _ = c.Write([]byte("cd"))
	_, _ = c.Write(nil)
	if c.String() != "abc" || !c.truncated {
		t.Fatal(c.String())
	}
}

func processGone(pid int) bool {
	err := syscall.Kill(pid, 0)
	return errors.Is(err, syscall.ESRCH)
}

func TestTimeoutKillsProcessGroup(t *testing.T) {
	r := newRunner(t, Config{})
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	s := addScript(t, r, Script{Body: `sleep 30 &
echo $! > "$CSD_PARAM_PIDFILE"
echo started
sleep 30`, Timeout: contracts.Duration(300 * time.Millisecond), Params: []Param{{Name: "pidfile", Type: PText}}})
	start := time.Now()
	run, err := r.Execute(context.Background(), s.ID, map[string]any{"pidfile": pidFile}, principal)
	if err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("took %v", el)
	}
	if run.State != RunTimeout || !strings.Contains(run.Error, "timeout") || !strings.Contains(run.Stdout, "started") {
		t.Fatalf("%+v", run)
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	deadline := time.Now().Add(3 * time.Second)
	for !processGone(pid) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("background child %d survived timeout", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestBackgroundChildKilledAfterNormalExit(t *testing.T) {
	r := newRunner(t, Config{})
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	s := addScript(t, r, Script{Body: `sleep 30 >/dev/null 2>&1 &
echo $! > "$CSD_PARAM_PIDFILE"`, Params: []Param{{Name: "pidfile", Type: PText}}})
	run, err := r.Execute(context.Background(), s.ID, map[string]any{"pidfile": pidFile}, principal)
	if err != nil || run.State != RunSucceeded {
		t.Fatal(err, run)
	}
	b, _ := os.ReadFile(pidFile)
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	deadline := time.Now().Add(3 * time.Second)
	for !processGone(pid) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("orphan survived")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestConcurrencyLimit(t *testing.T) {
	r := newRunner(t, Config{})
	dir := t.TempDir()
	s := addScript(t, r, Script{Body: `touch "$CSD_PARAM_DIR/$CSD_RUN_ID"
sleep 0.2
n=$(ls "$CSD_PARAM_DIR" | wc -l | tr -d ' ')
rm "$CSD_PARAM_DIR/$CSD_RUN_ID"
echo "{\"n\":$n}"`, Params: []Param{{Name: "dir", Type: PText}}})
	var ids []string
	for i := 0; i < 6; i++ {
		run, err := r.Start(context.Background(), s.ID, map[string]any{"dir": dir}, principal)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, run.ID)
	}
	max := 0.0
	for _, id := range ids {
		run, err := r.Wait(context.Background(), id)
		if err != nil || run.State != RunSucceeded {
			t.Fatal(err, run)
		}
		if n := run.Outputs["n"].(float64); n > max {
			max = n
		}
	}
	if max > 2 || max < 1 {
		t.Fatalf("max concurrent %v", max)
	}
}

func TestQueueLimitAndCancel(t *testing.T) {
	r := newRunner(t, Config{Concurrency: 1, MaxQueued: 1})
	s := addScript(t, r, Script{Body: "sleep 30"})
	a, err := r.Start(context.Background(), s.ID, nil, principal)
	if err != nil {
		t.Fatal(err)
	}
	waitRunning(t, r, a.ID) // a holds the only slot before b is queued
	b, err := r.Start(context.Background(), s.ID, nil, principal)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.Start(context.Background(), s.ID, nil, principal)
	if code(t, err) != contracts.ErrResourceLimit {
		t.Fatal(err)
	}
	// b is queued behind a
	if got, _ := r.Get(b.ID); got.State != RunQueued {
		t.Fatal(got.State)
	}
	if err := r.Cancel(b.ID); err != nil {
		t.Fatal(err)
	}
	gb, _ := r.Wait(context.Background(), b.ID)
	if gb.State != RunCanceled || !strings.Contains(gb.Error, "queued") {
		t.Fatalf("%+v", gb)
	}
	waitRunning(t, r, a.ID)
	_ = r.Cancel(a.ID)
	ga, _ := r.Wait(context.Background(), a.ID)
	if ga.State != RunCanceled {
		t.Fatalf("%+v", ga)
	}
	if err := r.Cancel("nope"); code(t, err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := r.Wait(context.Background(), "nope"); code(t, err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := r.Get("nope"); code(t, err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if len(r.Runs(s.ID)) != 2 || len(r.Runs("other")) != 0 || r.Runs("")[0].ID != b.ID {
		t.Fatal(r.Runs(""))
	}
}

func waitRunning(t *testing.T, r *Runner, id string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		g, _ := r.Get(id)
		if g.State == RunRunning {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("never running")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestExecuteContextCancel(t *testing.T) {
	r := newRunner(t, Config{})
	s := addScript(t, r, Script{Body: "sleep 30"})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	run, err := r.Execute(ctx, s.ID, nil, principal)
	if err != nil || run.State != RunCanceled {
		t.Fatal(err, run)
	}
	// Wait with expired ctx returns snapshot immediately
	b, _ := r.Start(context.Background(), s.ID, nil, principal)
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	if g, _ := r.Wait(ctx2, b.ID); g.final() {
		t.Fatal("should not be final")
	}
	_ = r.Cancel(b.ID)
}

func TestShutdown(t *testing.T) {
	r := NewRunner(Config{WorkRoot: t.TempDir()})
	s := addScript(t, r, Script{Body: "sleep 30"})
	run, _ := r.Start(context.Background(), s.ID, nil, principal)
	waitRunning(t, r, run.ID)
	r.Shutdown()
	g, _ := r.Get(run.ID)
	if g.State != RunCanceled {
		t.Fatal(g.State)
	}
	if _, err := r.Start(context.Background(), s.ID, nil, principal); code(t, err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
}

func TestStartErrors(t *testing.T) {
	r := newRunner(t, Config{PythonPath: "/nonexistent/python3"})
	if _, err := r.Start(context.Background(), "missing", nil, principal); code(t, err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	s := addScript(t, r, Script{Body: "true", Params: []Param{{Name: "n", Type: PInteger, Required: true}}})
	if _, err := r.Start(context.Background(), s.ID, nil, principal); code(t, err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	py := addScript(t, r, Script{Language: LangPython, Body: "print(1)"})
	if _, err := r.Execute(context.Background(), py.ID, nil, principal); code(t, err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	if _, err := r.Execute(context.Background(), s.ID, map[string]any{"n": "x"}, principal); code(t, err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	r2 := newRunner(t, Config{ShPath: "/nonexistent/sh"})
	s2 := addScript(t, r2, Script{Body: "true"})
	if _, err := r2.Execute(context.Background(), s2.ID, nil, principal); code(t, err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	if _, err := r2.interpreter("ruby"); code(t, err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
}

func TestInterpreters(t *testing.T) {
	r := newRunner(t, Config{PythonPath: "/nonexistent/python3"})
	in := r.Interpreters()
	if len(in) != 2 || !in[0].Available || in[0].Language != LangShell || in[1].Available {
		t.Fatalf("%+v", in)
	}
	// default lookup
	r2 := newRunner(t, Config{})
	_, lookErr := exec.LookPath("python3")
	if got := r2.Interpreters()[1].Available; got != (lookErr == nil) {
		t.Fatal(got)
	}
	if r2.Store() == nil {
		t.Fatal()
	}
}

func TestPython(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}
	r := newRunner(t, Config{})
	s := addScript(t, r, Script{Language: LangPython, Body: `import json, os, sys
d = json.load(sys.stdin)
print(json.dumps({"x": d["params"]["x"] * 2, "env": os.environ["CSD_PARAM_X"]}))
`, Params: []Param{{Name: "x", Type: PInteger}}})
	run, err := r.Execute(context.Background(), s.ID, map[string]any{"x": 21.0}, principal)
	if err != nil || run.State != RunSucceeded {
		t.Fatal(err, run)
	}
	if run.Outputs["x"] != 42.0 || run.Outputs["env"] != "21" {
		t.Fatal(run.Outputs)
	}
}

func TestSandboxErrors(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	_ = os.WriteFile(file, nil, 0o600)
	r := newRunner(t, Config{WorkRoot: filepath.Join(file, "sub")})
	s := addScript(t, r, Script{Body: "true"})
	run, err := r.Execute(context.Background(), s.ID, nil, principal)
	if err != nil || run.State != RunError || !strings.Contains(run.Error, "work root") {
		t.Fatal(err, run)
	}
	// keep workdir
	r2 := newRunner(t, Config{KeepWorkdir: true})
	s2 := addScript(t, r2, Script{Body: "echo $CSD_WORKDIR"})
	run2, _ := r2.Execute(context.Background(), s2.ID, nil, principal)
	if _, err := os.Stat(strings.TrimSpace(run2.Stdout)); err != nil {
		t.Fatal("workdir not kept", err)
	}
}

func TestCredential(t *testing.T) {
	cur, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	tests := []struct {
		user string
		code contracts.ErrorCode
		nilC bool
	}{
		{"", "", true},
		{"csd-no-such-user-xyz", contracts.ErrUnavailable, false},
		{"root", contracts.ErrInvalid, false},
		{cur.Username, "", true},
	}
	if os.Geteuid() != 0 {
		if _, err := user.Lookup("nobody"); err == nil && cur.Username != "nobody" {
			tests = append(tests, struct {
				user string
				code contracts.ErrorCode
				nilC bool
			}{"nobody", contracts.ErrUnavailable, false})
		}
	}
	for _, tc := range tests {
		r := newRunner(t, Config{User: tc.user})
		c, err := r.credential()
		if tc.code != "" {
			if err == nil || code(t, err) != tc.code {
				t.Errorf("%s: %v", tc.user, err)
			}
			continue
		}
		if err != nil || (c == nil) != tc.nilC {
			t.Errorf("%s: %v %v", tc.user, c, err)
		}
	}
	// a run with an unusable user ends in RunError
	r := newRunner(t, Config{User: "csd-no-such-user-xyz"})
	s := addScript(t, r, Script{Body: "true"})
	run, _ := r.Execute(context.Background(), s.ID, nil, principal)
	if run.State != RunError {
		t.Fatal(run)
	}
	// chownTree to self works; error on missing dir
	if err := chownTree(t.TempDir(), &runAs{uid: uint32(os.Getuid()), gid: uint32(os.Getgid())}); err != nil {
		t.Fatal(err)
	}
	if err := chownTree("/nonexistent-dir-xyz", &runAs{}); err == nil {
		t.Fatal()
	}
}

func TestHistoryTrim(t *testing.T) {
	r := newRunner(t, Config{History: 2})
	s := addScript(t, r, Script{Body: "true"})
	for i := 0; i < 4; i++ {
		if _, err := r.Execute(context.Background(), s.ID, nil, principal); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(r.Runs("")); n > 3 {
		t.Fatalf("history %d", n)
	}
	// trim does not drop running runs
	r.mu.Lock()
	r.runs = map[string]*Run{"a": {State: RunRunning}, "b": {State: RunRunning}, "c": {State: RunRunning}}
	r.order = []string{"a", "b", "c"}
	r.trimLocked()
	n := len(r.order)
	r.mu.Unlock()
	if n != 3 {
		t.Fatal(n)
	}
}

func TestSaveScript(t *testing.T) {
	r := newRunner(t, Config{})
	s := addScript(t, r, Script{Body: "true"})
	if s.ID == "" || s.Timeout != contracts.Duration(DefaultTimeout) {
		t.Fatal(s)
	}
	s.Body = "false"
	created := s.CreatedAt
	out, err := r.SaveScript(context.Background(), s)
	if err != nil || out.CreatedAt != created || out.Body != "false" {
		t.Fatal(err, out)
	}
	if _, err := r.SaveScript(context.Background(), Script{ID: "scr_missing", Name: "x", Language: LangShell, Body: "x"}); code(t, err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if _, err := r.SaveScript(context.Background(), Script{}); code(t, err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
}

func TestScriptValidate(t *testing.T) {
	ok := func(f func(*Script)) Script {
		s := Script{Name: "n", Language: LangShell, Body: "true"}
		f(&s)
		return s
	}
	many := make([]Param, MaxParams+1)
	for i := range many {
		many[i] = Param{Name: "p" + strconv.Itoa(i), Type: PText}
	}
	tests := []struct {
		name string
		s    Script
		ok   bool
	}{
		{"ok", ok(func(*Script) {}), true},
		{"no name", ok(func(s *Script) { s.Name = "  " }), false},
		{"long name", ok(func(s *Script) { s.Name = strings.Repeat("x", 129) }), false},
		{"bad lang", ok(func(s *Script) { s.Language = "perl" }), false},
		{"no body", ok(func(s *Script) { s.Body = "" }), false},
		{"big body", ok(func(s *Script) { s.Body = strings.Repeat("x", MaxBodyBytes+1) }), false},
		{"neg timeout", ok(func(s *Script) { s.Timeout = -1 }), false},
		{"big timeout", ok(func(s *Script) { s.Timeout = contracts.Duration(2 * MaxTimeout) }), false},
		{"many params", ok(func(s *Script) { s.Params = many }), false},
		{"bad param name", ok(func(s *Script) { s.Params = []Param{{Name: "1x", Type: PText}} }), false},
		{"dup env name", ok(func(s *Script) { s.Params = []Param{{Name: "a_b", Type: PText}, {Name: "A_B", Type: PText}} }), false},
		{"bad type", ok(func(s *Script) { s.Params = []Param{{Name: "a", Type: "color"}} }), false},
		{"bad default", ok(func(s *Script) { s.Params = []Param{{Name: "a", Type: PInteger, Default: "x"}} }), false},
		{"good default", ok(func(s *Script) { s.Params = []Param{{Name: "a", Type: PInteger, Default: 5.0}} }), true},
	}
	for _, tc := range tests {
		if err := tc.s.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestCoerce(t *testing.T) {
	tests := []struct {
		typ  ParamType
		in   any
		want any
		err  bool
	}{
		{PText, "hello", "hello", false},
		{PText, 1.5, "1.5", false},
		{PText, 7, "7", false},
		{PText, true, "true", false},
		{PText, []any{1}, nil, true},
		{PText, strings.Repeat("x", 64<<10+1), nil, true},
		{PSecret, "s", "s", false},
		{PDevice, "dev1", "dev1", false},
		{PDevice, "", nil, true},
		{PDeviceGroup, "g", "g", false},
		{PInteger, "42", int64(42), false},
		{PInteger, 42.0, int64(42), false},
		{PInteger, 1.5, nil, true},
		{PInteger, "x", nil, true},
		{PBoolean, "true", true, false},
		{PBoolean, false, false, false},
		{PBoolean, "maybe", nil, true},
		{PIP, "192.0.2.1", "192.0.2.1", false},
		{PIP, "2001:db8::1", "2001:db8::1", false},
		{PIP, "300.1.1.1", nil, true},
		{PSubnet, "198.51.100.0/24", "198.51.100.0/24", false},
		{PSubnet, "198.51.100.0", nil, true},
		{PInterface, "eth0.100", "eth0.100", false},
		{PInterface, "eth 0", nil, true},
		{PFile, "configs/a.txt", "configs/a.txt", false},
		{PFile, "/etc/passwd", nil, true},
		{PFile, "../x", nil, true},
		{PFile, "a/../../x", nil, true},
		{PFile, "", nil, true},
		{PTimeout, "30s", "30s", false},
		{PTimeout, "-1s", nil, true},
		{PTimeout, "soon", nil, true},
		{"color", "red", nil, true},
	}
	for _, tc := range tests {
		got, err := coerce(tc.typ, tc.in)
		if (err != nil) != tc.err || (!tc.err && got != tc.want) {
			t.Errorf("%s %v: got %v (%T) err %v", tc.typ, tc.in, got, got, err)
		}
	}
}

func TestResolveParamsAndEnvName(t *testing.T) {
	s := Script{Params: []Param{{Name: "a", Type: PText, Required: true}, {Name: "b", Type: PInteger, Default: 1.0}, {Name: "c", Type: PText}}}
	got, err := s.ResolveParams(map[string]any{"a": "x"})
	if err != nil || got["a"] != "x" || got["b"] != int64(1) || len(got) != 2 {
		t.Fatal(got, err)
	}
	for _, in := range []map[string]any{{}, {"a": "x", "z": 1}, {"a": []any{}}} {
		if _, err := s.ResolveParams(in); err == nil {
			t.Errorf("%v accepted", in)
		}
	}
	if EnvName("mgmt-ip.v4") != "MGMT_IP_V4" || EnvName("a1") != "A1" {
		t.Fatal(EnvName("mgmt-ip.v4"))
	}
}

func TestMemStore(t *testing.T) {
	m := NewMemStore()
	ctx := context.Background()
	if _, err := m.Get(ctx, "x"); code(t, err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	if err := m.Delete(ctx, "x"); code(t, err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	for i := 0; i < MaxScripts; i++ {
		if err := m.Put(ctx, Script{ID: strconv.Itoa(i), Name: "s" + strconv.Itoa(1000-i)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := m.Put(ctx, Script{ID: "over"}); code(t, err) != contracts.ErrResourceLimit {
		t.Fatal(err)
	}
	if err := m.Put(ctx, Script{ID: "0", Name: "replace"}); err != nil {
		t.Fatal("replace at capacity", err)
	}
	list, _ := m.List(ctx)
	if len(list) != MaxScripts || list[0].Name > list[1].Name {
		t.Fatal(len(list))
	}
	if err := m.Delete(ctx, "0"); err != nil {
		t.Fatal(err)
	}
}

type failStore struct{ *MemStore }

func (failStore) List(context.Context) ([]Script, error) { return nil, errors.New("db down") }

func TestHTTPHandlers(t *testing.T) {
	r := newRunner(t, Config{})
	mux := http.NewServeMux()
	r.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	do := func(method, path, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	st, m := do("POST", "/api/v1/scripts", `{"name":"hi","language":"sh","body":"echo '{\"ok\":true}'"}`)
	if st != 201 {
		t.Fatal(st, m)
	}
	id := m["id"].(string)
	st, m = do("POST", "/api/v1/scripts/"+id+"/run", `{"wait":"10s"}`)
	if st != 200 || m["state"] != "succeeded" || m["outputs"].(map[string]any)["ok"] != true {
		t.Fatal(st, m)
	}
	runID := m["id"].(string)
	slow := addScript(t, r, Script{Body: "sleep 30"})
	st, m = do("POST", "/api/v1/scripts/"+slow.ID+"/run", `{}`)
	if st != 202 {
		t.Fatal(st, m)
	}
	slowRun := m["id"].(string)
	checks := []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/api/v1/scripts", "", 200},
		{"GET", "/api/v1/scripts/" + id, "", 200},
		{"GET", "/api/v1/scripts/nope", "", 404},
		{"PUT", "/api/v1/scripts/" + id, `{"name":"hi2","language":"sh","body":"true"}`, 200},
		{"PUT", "/api/v1/scripts/" + id, `{"bad":1}`, 400},
		{"POST", "/api/v1/scripts", `{"name":"x","language":"perl","body":"1"}`, 400},
		{"GET", "/api/v1/scripts/interpreters", "", 200},
		{"GET", "/api/v1/scripts/runs?script_id=" + id, "", 200},
		{"GET", "/api/v1/scripts/runs/" + runID, "", 200},
		{"GET", "/api/v1/scripts/runs/nope", "", 404},
		{"POST", "/api/v1/scripts/runs/" + slowRun + "/cancel", "", 202},
		{"POST", "/api/v1/scripts/runs/nope/cancel", "", 404},
		{"POST", "/api/v1/scripts/nope/run", `{}`, 404},
		{"POST", "/api/v1/scripts/" + id + "/run", `x`, 400},
		{"POST", "/api/v1/scripts/" + id + "/run", `{"wait":"1h"}`, 200},
		{"DELETE", "/api/v1/scripts/" + id, "", 204},
		{"DELETE", "/api/v1/scripts/" + id, "", 404},
	}
	for _, c := range checks {
		if st, m := do(c.method, c.path, c.body); st != c.status {
			t.Errorf("%s %s: %d %v", c.method, c.path, st, m)
		}
	}
	// list error path
	r2 := newRunner(t, Config{Store: &failStore{MemStore: NewMemStore()}})
	mux2 := http.NewServeMux()
	r2.Register(mux2)
	rec := httptest.NewRecorder()
	mux2.ServeHTTP(rec, httptest.NewRequest("GET", "/api/v1/scripts", nil))
	if rec.Code != 500 {
		t.Fatal(rec.Code)
	}
}

// Concurrency safety: many parallel Get/Runs while runs progress (race detector).
func TestConcurrentAccess(t *testing.T) {
	r := newRunner(t, Config{})
	s := addScript(t, r, Script{Body: "echo x"})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			run, err := r.Start(context.Background(), s.ID, nil, principal)
			if err != nil {
				return
			}
			for j := 0; j < 10; j++ {
				_, _ = r.Get(run.ID)
				_ = r.Runs("")
			}
			_, _ = r.Wait(context.Background(), run.ID)
		}()
	}
	wg.Wait()
}
