package mcptools

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/configmgmt"
	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/app/files"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/app/script"
	"github.com/perrosenlind/consoleserver/internal/app/timeline"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var mcpP = contracts.Principal{Name: "anonymous", Source: contracts.SourceMCP, ClientID: "m1"}

func tool(t *testing.T, p mcp.ToolProvider, name string) mcp.Tool {
	t.Helper()
	for _, tl := range p.Tools() {
		if tl.Name == name {
			return tl
		}
	}
	t.Fatalf("no tool %s", name)
	return mcp.Tool{}
}

type out struct {
	r   *mcp.Result
	err error
}

func call(t *testing.T, p mcp.ToolProvider, name string, args any) out {
	t.Helper()
	b, _ := json.Marshal(args)
	r, err := tool(t, p, name).Handler(context.Background(), mcp.Call{Principal: mcpP, Args: b})
	return out{r, err}
}

func ok(t *testing.T, o out) map[string]any {
	r, err := o.r, o.err
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if r.IsError {
		t.Fatalf("tool error: %s", r.Content[0].Text)
	}
	b, _ := json.Marshal(r.StructuredContent)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func isErr(t *testing.T, o out, code contracts.ErrorCode) {
	r, err := o.r, o.err
	t.Helper()
	if code == "params" {
		if err == nil || !mcp.IsInvalidParams(err) {
			t.Fatalf("want invalid params, got %v %+v", err, r)
		}
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	if !r.IsError || !strings.Contains(r.Content[0].Text, string(code)) {
		t.Fatalf("want %s, got %+v", code, r.Content)
	}
}

func newFiles(t *testing.T) *files.Manager {
	m, err := files.New(files.Config{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m
}

func TestFileTools(t *testing.T) {
	m := newFiles(t)
	p := Files(m)
	var o out
	for _, tl := range p.Tools() {
		if len(tl.InputSchema) == 0 {
			t.Fatal(tl.Name)
		}
	}
	res := ok(t, call(t, p, "write_file", map[string]any{"path": "configs/r1.conf", "text": "hostname r1\n"}))
	if res["sha256"] == "" {
		t.Fatal(res)
	}
	o = call(t, p, "write_file", map[string]any{"path": "configs/r1.conf", "text": "x"})
	isErr(t, o, contracts.ErrConflict) // exists, no overwrite
	sum := sha256.Sum256([]byte("hostname r1\n"))
	ok(t, call(t, p, "write_file", map[string]any{"path": "/configs/r1.conf", "text": "hostname r2\n", "expected_sha256": hex.EncodeToString(sum[:])}))
	o = call(t, p, "write_file", map[string]any{"path": "configs/r1.conf", "text": "x", "expected_sha256": hex.EncodeToString(sum[:])})
	isErr(t, o, contracts.ErrConflict)
	o = call(t, p, "write_file", map[string]any{"path": "firmware/x.bin", "text": "x"})
	isErr(t, o, "params")
	o = call(t, p, "write_file", map[string]any{"path": "configs", "text": "x"})
	isErr(t, o, "params")
	o = call(t, p, "write_file", map[string]any{"path": "misc/big", "text": strings.Repeat("x", MaxWriteBytes+1)})
	isErr(t, o, "params")
	o = call(t, p, "write_file", map[string]any{"nope": 1})
	isErr(t, o, "params")

	res = ok(t, call(t, p, "read_file", map[string]any{"path": "configs/r1.conf"}))
	if res["text"] != "hostname r2\n" || res["truncated"] != false {
		t.Fatal(res)
	}
	res = ok(t, call(t, p, "read_file", map[string]any{"path": "configs/r1.conf", "offset": 9, "max_bytes": 1}))
	if res["text"] != "r" || res["truncated"] != true {
		t.Fatal(res)
	}
	_, _ = m.Upload(context.Background(), "misc/bin", strings.NewReader("a\x00b"), files.UploadOptions{})
	res = ok(t, call(t, p, "read_file", map[string]any{"path": "misc/bin"}))
	if res["binary"] != true || res["sha256"] == "" {
		t.Fatal(res)
	}
	o = call(t, p, "read_file", map[string]any{"path": "configs/missing"})
	isErr(t, o, contracts.ErrNotFound)
	o = call(t, p, "read_file", map[string]any{"path": "configs/r1.conf", "offset": -1})
	isErr(t, o, "params")
	o = call(t, p, "read_file", map[string]any{"x": 1})
	isErr(t, o, "params")

	res = ok(t, call(t, p, "list_files", map[string]any{"path": "configs"}))
	if len(res["items"].([]any)) != 1 {
		t.Fatal(res)
	}
	ok(t, call(t, p, "list_files", map[string]any{"limit": 9999}))
	o = call(t, p, "list_files", map[string]any{"path": "../etc"})
	isErr(t, o, contracts.ErrInvalid)
	o = call(t, p, "list_files", map[string]any{"bad": 1})
	isErr(t, o, "params")

	res = ok(t, call(t, p, "file_checksum", map[string]any{"path": "configs/r1.conf", "algos": "sha256,md5"}))
	if res["md5"] == "" || res["sha256"] == "" {
		t.Fatal(res)
	}
	ok(t, call(t, p, "file_checksum", map[string]any{"path": "configs/r1.conf"}))
	o = call(t, p, "file_checksum", map[string]any{"path": "configs/r1.conf", "algos": "crc"})
	isErr(t, o, "params")
	o = call(t, p, "file_checksum", map[string]any{"path": "configs/none"})
	isErr(t, o, contracts.ErrNotFound)
	o = call(t, p, "file_checksum", map[string]any{"x": 1})
	isErr(t, o, "params")

	res = ok(t, call(t, p, "diff", map[string]any{"left_path": "configs/r1.conf", "right_text": "hostname r3\n"}))
	if !strings.Contains(res["unified"].(string), "+hostname r3") || res["identical"] != false {
		t.Fatal(res)
	}
	res = ok(t, call(t, p, "diff", map[string]any{"left_text": "a\n", "right_text": "a\n", "context_lines": 0}))
	if res["identical"] != true {
		t.Fatal(res)
	}
	big := strings.Repeat("line\n", 20000)
	res = ok(t, call(t, p, "diff", map[string]any{"left_text": "", "right_text": big}))
	if res["truncated"] != true {
		t.Fatal("not truncated")
	}
	o = call(t, p, "diff", map[string]any{"left_path": "x", "left_text": "y"})
	isErr(t, o, "params")
	o = call(t, p, "diff", map[string]any{"left_text": "a", "right_path": "configs/none"})
	isErr(t, o, contracts.ErrNotFound)
	o = call(t, p, "diff", map[string]any{"q": 1})
	isErr(t, o, "params")
}

// fakeConfig implements ConfigService.
type fakeConfig struct {
	change   configmgmt.Change
	deployed []configmgmt.DeployRequest
	fail     error
}

func (f *fakeConfig) StartCapture(_ context.Context, r configmgmt.CaptureRequest) (configmgmt.Job, error) {
	if f.fail != nil {
		return configmgmt.Job{}, f.fail
	}
	if r.Principal.Source != contracts.SourceMCP {
		return configmgmt.Job{}, contracts.Errf(contracts.ErrInvalid, "principal")
	}
	return configmgmt.Job{ID: "j1", Kind: "capture", DeviceID: r.DeviceID}, nil
}
func (f *fakeConfig) StartDeploy(_ context.Context, r configmgmt.DeployRequest) (configmgmt.Job, error) {
	f.deployed = append(f.deployed, r)
	return configmgmt.Job{ID: "j2", Kind: "deploy", ChangeID: r.ChangeID}, nil
}
func (f *fakeConfig) Job(id string) (configmgmt.Job, error) {
	if id != "j1" {
		return configmgmt.Job{}, contracts.Errf(contracts.ErrNotFound, "job")
	}
	return configmgmt.Job{ID: id}, nil
}
func (f *fakeConfig) WaitJob(ctx context.Context, id string) (configmgmt.Job, error) {
	if id == "slow" {
		<-ctx.Done()
		return configmgmt.Job{}, ctx.Err()
	}
	return configmgmt.Job{ID: id, State: "succeeded"}, nil
}
func (f *fakeConfig) Preview(_ context.Context, r configmgmt.PreviewRequest) (*configmgmt.Change, error) {
	c := f.change
	return &c, f.fail
}
func (f *fakeConfig) GetChange(_ context.Context, id string) (*configmgmt.Change, error) {
	if id != f.change.ID {
		return nil, contracts.Errf(contracts.ErrNotFound, "change")
	}
	c := f.change
	return &c, nil
}

type fakeApprovals struct{ m map[string]contracts.Approval }

func (f *fakeApprovals) Create(_ context.Context, a contracts.Approval) (contracts.Approval, error) {
	a.ID = "ap1"
	a.State = contracts.ApprovalPending
	f.m[a.ID] = a
	return a, nil
}
func (f *fakeApprovals) Get(_ context.Context, id string) (contracts.Approval, error) {
	a, ok := f.m[id]
	if !ok {
		return a, contracts.Errf(contracts.ErrNotFound, "approval")
	}
	return a, nil
}

type fakeConfigStore struct{ configmgmt.ConfigStore }

func (fakeConfigStore) List(_ context.Context, dev, _ string, _ int) (contracts.Page[configmgmt.ConfigMeta], error) {
	if dev == "bad" {
		return contracts.Page[configmgmt.ConfigMeta]{}, contracts.Errf(contracts.ErrNotFound, "device")
	}
	return contracts.Page[configmgmt.ConfigMeta]{Items: []configmgmt.ConfigMeta{{ID: "c1", DeviceID: dev}}}, nil
}

func TestConfigTools(t *testing.T) {
	fc := &fakeConfig{change: configmgmt.Change{ID: "ch1", DeviceID: "d1"}}
	ap := &fakeApprovals{m: map[string]contracts.Approval{}}
	p := Config(fc, fakeConfigStore{}, ap)
	var o out

	res := ok(t, call(t, p, "list_config_snapshots", map[string]any{"device_id": "d1", "limit": 900}))
	if len(res["items"].([]any)) != 1 {
		t.Fatal(res)
	}
	o = call(t, p, "list_config_snapshots", map[string]any{"device_id": "bad"})
	isErr(t, o, contracts.ErrNotFound)
	ok(t, call(t, p, "capture_config", map[string]any{"device_id": "d1"}))
	ok(t, call(t, p, "get_config_job", map[string]any{"job_id": "j1"}))
	ok(t, call(t, p, "get_config_job", map[string]any{"job_id": "j9", "wait_ms": 10}))
	o = call(t, p, "get_config_job", map[string]any{"job_id": "slow", "wait_ms": 10})
	isErr(t, o, contracts.ErrNotFound)
	ok(t, call(t, p, "preview_config_deploy", map[string]any{"device_id": "d1", "content": "hostname x"}))
	o = call(t, p, "preview_config_deploy", map[string]any{"device_id": "d1"})
	isErr(t, o, "params")

	// apply: first call queues an approval
	o = call(t, p, "apply_config_deploy", map[string]any{"change_id": "ch1"})
	isErr(t, o, contracts.ErrApprovalRequired)
	if len(fc.deployed) != 0 || ap.m["ap1"].Source != contracts.SourceMCP || ap.m["ap1"].Action != ApprovalAction {
		t.Fatal(ap.m, fc.deployed)
	}
	o = call(t, p, "apply_config_deploy", map[string]any{"change_id": "ch1", "approval_id": "ap1"})
	isErr(t, o, contracts.ErrApprovalRequired) // still pending
	a := ap.m["ap1"]
	a.State = contracts.ApprovalApproved
	ap.m["ap1"] = a
	res = ok(t, call(t, p, "apply_config_deploy", map[string]any{"change_id": "ch1", "approval_id": "ap1"}))
	if res["id"] != "j2" || len(fc.deployed) != 1 || fc.deployed[0].ApprovalID != "ap1" {
		t.Fatal(res, fc.deployed)
	}
	ap.m["other"] = contracts.Approval{ID: "other", Action: "send", State: contracts.ApprovalApproved}
	o = call(t, p, "apply_config_deploy", map[string]any{"change_id": "ch1", "approval_id": "other"})
	isErr(t, o, contracts.ErrInvalid)
	o = call(t, p, "apply_config_deploy", map[string]any{"change_id": "ch1", "approval_id": "missing"})
	isErr(t, o, contracts.ErrNotFound)
	o = call(t, p, "apply_config_deploy", map[string]any{"change_id": "nope"})
	isErr(t, o, contracts.ErrNotFound)
	o = call(t, Config(fc, fakeConfigStore{}, nil), "apply_config_deploy", map[string]any{"change_id": "ch1"})
	isErr(t, o, contracts.ErrUnavailable)
	fc.fail = contracts.Errf(contracts.ErrUnavailable, "x")
	o = call(t, p, "capture_config", map[string]any{"device_id": "d1"})
	isErr(t, o, contracts.ErrUnavailable)
	for _, n := range []string{"list_config_snapshots", "capture_config", "get_config_job", "preview_config_deploy", "apply_config_deploy"} {
		o = call(t, p, n, map[string]any{"zzz": 1})
		isErr(t, o, "params")
	}
}

func TestLogTools(t *testing.T) {
	ev := events.NewMemStore(events.Options{})
	_, _ = ev.Publish(context.Background(), contracts.Event{Category: "audit", Severity: "info", Type: "x", Message: "hello"})
	_, _ = ev.Publish(context.Background(), contracts.Event{Category: "usb", Severity: "warning", Type: "y", Message: "plug"})
	tl := timeline.New(timeline.EventSource{Store: ev})
	p := Logs(ev, tl)
	var o out
	res := ok(t, call(t, p, "list_events", map[string]any{"category": "usb"}))
	if len(res["items"].([]any)) != 1 {
		t.Fatal(res)
	}
	res = ok(t, call(t, p, "list_events", map[string]any{"severity_min": "warning", "limit": 9999}))
	if len(res["items"].([]any)) != 1 {
		t.Fatal(res)
	}
	o = call(t, p, "list_events", map[string]any{"severity_min": "loud"})
	isErr(t, o, "params")
	o = call(t, p, "list_events", map[string]any{"bogus": 1})
	isErr(t, o, "params")

	res = ok(t, call(t, p, "get_timeline", map[string]any{"since": "-1h", "limit": 0}))
	if len(res["items"].([]any)) != 2 {
		t.Fatal(res)
	}
	ok(t, call(t, p, "get_timeline", map[string]any{"since": time.Now().Add(-time.Hour).Format(time.RFC3339), "until": "1m"}))
	o = call(t, p, "get_timeline", map[string]any{"since": "yesterday"})
	isErr(t, o, "params")
	o = call(t, p, "get_timeline", map[string]any{"until": "later"})
	isErr(t, o, "params")
	many := make([]string, 33)
	o = call(t, p, "get_timeline", map[string]any{"device_ids": many})
	isErr(t, o, "params")
	o = call(t, p, "get_timeline", map[string]any{"bogus": 1})
	isErr(t, o, "params")
	if len(Logs(nil, nil).Tools()) != 0 {
		t.Fatal("nil sources must add no tools")
	}
}

func TestScriptTools(t *testing.T) {
	st := script.NewMemStore()
	r := script.NewRunner(script.Config{Store: st, WorkRoot: t.TempDir()})
	t.Cleanup(r.Shutdown)
	sc, err := r.SaveScript(context.Background(), script.Script{Name: "echo", Language: script.LangShell,
		Body: "echo hi", Params: []script.Param{{Name: "who", Type: script.PText}}})
	if err != nil {
		t.Fatal(err)
	}
	p := Scripts(r)
	var o out
	res := ok(t, call(t, p, "list_scripts", map[string]any{}))
	if len(res["items"].([]any)) != 1 {
		t.Fatal(res)
	}
	res = ok(t, call(t, p, "list_scripts", map[string]any{"q": "nomatch"}))
	if len(res["items"].([]any)) != 0 {
		t.Fatal(res)
	}
	res = ok(t, call(t, p, "run_script", map[string]any{"script_id": sc.ID, "wait_ms": 30000}))
	if res["state"] != "succeeded" || !strings.Contains(res["stdout"].(string), "hi") || res["exit_code"] != float64(0) {
		t.Fatal(res)
	}
	id := res["script_run_id"].(string)
	ok(t, call(t, p, "get_script_run", map[string]any{"script_run_id": id}))
	ok(t, call(t, p, "run_script", map[string]any{"script_id": sc.ID}))
	o = call(t, p, "get_script_run", map[string]any{"script_run_id": "nope"})
	isErr(t, o, contracts.ErrNotFound)
	o = call(t, p, "run_script", map[string]any{"script_id": "nope"})
	isErr(t, o, contracts.ErrNotFound)
	for _, n := range []string{"list_scripts", "run_script", "get_script_run"} {
		o = call(t, p, n, map[string]any{"zzz": 1})
		isErr(t, o, "params")
	}
	if s, tr := clip(strings.Repeat("x", MaxOutputText+5)); !tr || len(s) != MaxOutputText {
		t.Fatal("clip")
	}
	v := runView(script.Run{ID: "r", Error: "e", Outputs: map[string]any{"a": 1}})
	if v["error"] != "e" || v["outputs"] == nil {
		t.Fatal(v)
	}
}

func TestHelpers(t *testing.T) {
	if !isBinary([]byte{1, 0}) || isBinary([]byte("ok")) {
		t.Fatal("isBinary")
	}
	if !writableCategory("scripts/a.sh") || writableCategory("pcap/x") {
		t.Fatal("writable")
	}
	jr := jsonResult(make(chan int))
	if !jr.IsError {
		t.Fatal("unmarshalable")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("schema panic")
		}
	}()
	_ = io.EOF
	schema("{")
}
