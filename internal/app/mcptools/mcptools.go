// Package mcptools contributes the MCP tool groups that sit on top of
// app feature services without their own MCP provider (docs/07-mcp.md §3,
// ADR-024): files, configuration management, logs/events/timeline and
// scripts. All tools run with Call.Principal (Source MCP).
//
// Policy (ADR-024): no tool here touches secrets, plugins, updates or
// policy; write_file is restricted to configs/, scripts/ and misc/ (≤ 1 MiB,
// never firmware/); config deploys always go through an approval.
package mcptools

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/perrosenlind/consoleserver/internal/app/configmgmt"
	"github.com/perrosenlind/consoleserver/internal/app/diff"
	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/app/files"
	"github.com/perrosenlind/consoleserver/internal/app/mcp"
	"github.com/perrosenlind/consoleserver/internal/app/script"
	"github.com/perrosenlind/consoleserver/internal/app/timeline"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Limits.
const (
	MaxReadBytes  = 64 << 10 // read_file result
	MaxWriteBytes = 1 << 20  // write_file body
	MaxListItems  = 500
	MaxDiffBytes  = 64 << 10
	MaxScriptWait = 60 * time.Second
	MaxOutputText = 16 << 10 // per script stream in results
)

// WritableCategories are the file categories MCP may write (docs/07 §4.6).
var WritableCategories = []string{"configs", "scripts", "misc"}

func schema(s string) json.RawMessage {
	if !json.Valid([]byte(s)) {
		panic("mcptools: invalid schema JSON: " + s)
	}
	return json.RawMessage(s)
}

func boolp(b bool) *bool { return &b }

var (
	readOnly = &mcp.ToolAnnotations{ReadOnlyHint: boolp(true), OpenWorldHint: boolp(false)}
	writes   = &mcp.ToolAnnotations{ReadOnlyHint: boolp(false), DestructiveHint: boolp(false), OpenWorldHint: boolp(false)}
	device   = &mcp.ToolAnnotations{ReadOnlyHint: boolp(false), DestructiveHint: boolp(true), OpenWorldHint: boolp(true)}
)

func jsonResult(v any) *mcp.Result {
	b, err := json.Marshal(v)
	if err != nil {
		return mcp.ErrorResult(err, nil)
	}
	return mcp.TextResult(string(b), v)
}

func toolErr(err error) (*mcp.Result, error) {
	if mcp.IsInvalidParams(err) {
		return nil, err
	}
	return mcp.ErrorResult(err, nil), nil
}

// ---- files -----------------------------------------------------------------

// Files returns the files tool group (list_files, read_file, write_file,
// file_checksum, diff).
func Files(m *files.Manager) mcp.ToolProvider { return &fileTools{m: m} }

type fileTools struct{ m *files.Manager }

func (f *fileTools) Tools() []mcp.Tool {
	return []mcp.Tool{
		{
			Name: "list_files", Title: "List files",
			Description: "List a directory of the file manager (paths are relative to the files root, e.g. configs/ or pcap/).",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{"path":{"type":"string","maxLength":1024,"default":""},"limit":{"type":"integer","minimum":1,"maximum":500,"default":200},"cursor":{"type":"string"}}}`),
			Annotations: readOnly, Handler: f.list,
		},
		{
			Name: "read_file", Title: "Read text file",
			Description: "Read a text file (UTF-8, invalid bytes replaced) from offset, at most max_bytes (≤ 65536). Binary files return {binary:true,size,sha256}.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["path"],"properties":{"path":{"type":"string","minLength":1,"maxLength":1024},"offset":{"type":"integer","minimum":0,"default":0},"max_bytes":{"type":"integer","minimum":1,"maximum":65536,"default":65536}}}`),
			Annotations: readOnly, Handler: f.read,
		},
		{
			Name: "write_file", Title: "Write text file",
			Description: "Write a UTF-8 text file (≤ 1 MiB) below configs/, scripts/ or misc/. overwrite=false refuses existing files; expected_sha256 guards concurrent edits.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["path","text"],"properties":{"path":{"type":"string","minLength":1,"maxLength":1024},"text":{"type":"string"},"overwrite":{"type":"boolean","default":false},"expected_sha256":{"type":"string","pattern":"^[0-9a-fA-F]{64}$"}}}`),
			Annotations: writes, Handler: f.write,
		},
		{
			Name: "file_checksum", Title: "File checksum",
			Description: "Compute the SHA-256 (and optionally md5/sha1) of a file.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["path"],"properties":{"path":{"type":"string","minLength":1,"maxLength":1024},"algos":{"type":"string","default":"sha256","description":"comma list of sha256,md5,sha1"}}}`),
			Annotations: readOnly, Handler: f.checksum,
		},
		{
			Name: "diff", Title: "Diff two texts or files",
			Description: "Unified diff of two files (left_path/right_path) or texts (left_text/right_text). Result ≤ 64 KiB.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{"left_path":{"type":"string"},"left_text":{"type":"string"},"right_path":{"type":"string"},"right_text":{"type":"string"},"context_lines":{"type":"integer","minimum":0,"maximum":20,"default":3},"ignore_whitespace":{"type":"boolean"}}}`),
			Annotations: readOnly, Handler: f.diff,
		},
	}
}

func (f *fileTools) list(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var a struct {
		Path   string `json:"path"`
		Limit  int    `json:"limit"`
		Cursor string `json:"cursor"`
	}
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	if a.Limit <= 0 || a.Limit > MaxListItems {
		a.Limit = 200
	}
	p, err := f.m.List(ctx, strings.TrimPrefix(a.Path, "/"), a.Cursor, a.Limit)
	if err != nil {
		return toolErr(err)
	}
	return jsonResult(p), nil
}

func (f *fileTools) read(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var a struct {
		Path     string `json:"path"`
		Offset   int64  `json:"offset"`
		MaxBytes int    `json:"max_bytes"`
	}
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	if a.MaxBytes <= 0 || a.MaxBytes > MaxReadBytes {
		a.MaxBytes = MaxReadBytes
	}
	if a.Offset < 0 {
		return nil, mcp.InvalidParams("offset must be >= 0")
	}
	fh, ent, err := f.m.Open(ctx, strings.TrimPrefix(a.Path, "/"))
	if err != nil {
		return toolErr(err)
	}
	defer fh.Close()
	buf := make([]byte, a.MaxBytes)
	n, rerr := fh.ReadAt(buf, a.Offset)
	if n == 0 && rerr != nil && a.Offset < ent.Size {
		return toolErr(contracts.Errf(contracts.ErrInternal, "read failed"))
	}
	buf = buf[:n]
	if isBinary(buf) {
		sums, err := f.m.Checksum(ctx, ent.Path, []files.Algo{files.SHA256})
		if err != nil {
			return toolErr(err)
		}
		return jsonResult(map[string]any{"path": ent.Path, "binary": true, "size": ent.Size, "sha256": sums.SHA256}), nil
	}
	text := strings.ToValidUTF8(string(buf), "�")
	out := map[string]any{"path": ent.Path, "size": ent.Size, "offset": a.Offset, "bytes": n,
		"truncated": a.Offset+int64(n) < ent.Size, "text": text}
	return mcp.TextResult(text, out), nil
}

// isBinary treats NUL bytes as binary content.
func isBinary(b []byte) bool {
	for _, c := range b {
		if c == 0 {
			return true
		}
	}
	return false
}

func writableCategory(path string) bool {
	cat, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	for _, w := range WritableCategories {
		if cat == w {
			return true
		}
	}
	return false
}

func (f *fileTools) write(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var a struct {
		Path           string `json:"path"`
		Text           string `json:"text"`
		Overwrite      bool   `json:"overwrite"`
		ExpectedSHA256 string `json:"expected_sha256"`
	}
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	p := strings.TrimPrefix(a.Path, "/")
	if !writableCategory(p) || !strings.Contains(p, "/") {
		return nil, mcp.InvalidParams("write_file is limited to files below %s/", strings.Join(WritableCategories, "/, "))
	}
	if len(a.Text) > MaxWriteBytes {
		return nil, mcp.InvalidParams("text larger than %d bytes", MaxWriteBytes)
	}
	if !utf8.ValidString(a.Text) {
		return nil, mcp.InvalidParams("text must be valid UTF-8")
	}
	overwrite := a.Overwrite
	if want := strings.ToLower(a.ExpectedSHA256); want != "" {
		// Optimistic concurrency: the current content must still match.
		sums, err := f.m.Checksum(ctx, p, []files.Algo{files.SHA256})
		if err != nil {
			return toolErr(err)
		}
		if sums.SHA256 != want {
			return toolErr(&contracts.Error{Code: contracts.ErrConflict, Message: "file changed since it was read",
				Details: map[string]any{"reason": "sha256_mismatch", "current_sha256": sums.SHA256}})
		}
		overwrite = true
	}
	res, err := f.m.Upload(ctx, p, strings.NewReader(a.Text), files.UploadOptions{Overwrite: overwrite})
	if err != nil {
		return toolErr(err)
	}
	return jsonResult(res), nil
}

func (f *fileTools) checksum(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var a struct {
		Path  string `json:"path"`
		Algos string `json:"algos"`
	}
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	if a.Algos == "" {
		a.Algos = "sha256"
	}
	algos, err := files.ParseAlgos(a.Algos)
	if err != nil {
		return nil, mcp.InvalidParams("algos: %v", err)
	}
	sums, err := f.m.Checksum(ctx, strings.TrimPrefix(a.Path, "/"), algos)
	if err != nil {
		return toolErr(err)
	}
	return jsonResult(sums), nil
}

func (f *fileTools) side(ctx context.Context, name, path, text string) (string, string, error) {
	switch {
	case path != "" && text != "":
		return "", "", mcp.InvalidParams("%s: give either a path or a text", name)
	case path != "":
		s, err := f.m.ReadText(ctx, strings.TrimPrefix(path, "/"))
		return s, path, err
	default:
		return text, name, nil
	}
}

func (f *fileTools) diff(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var a struct {
		LeftPath         string `json:"left_path"`
		LeftText         string `json:"left_text"`
		RightPath        string `json:"right_path"`
		RightText        string `json:"right_text"`
		ContextLines     *int   `json:"context_lines"`
		IgnoreWhitespace bool   `json:"ignore_whitespace"`
	}
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	l, ll, err := f.side(ctx, "left", a.LeftPath, a.LeftText)
	if err != nil {
		return toolErr(err)
	}
	r, rl, err := f.side(ctx, "right", a.RightPath, a.RightText)
	if err != nil {
		return toolErr(err)
	}
	cl := 3
	if a.ContextLines != nil {
		cl = *a.ContextLines
	}
	res, err := diff.Unified(l, r, diff.Options{Context: cl, IgnoreWhitespace: a.IgnoreWhitespace, LeftLabel: ll, RightLabel: rl})
	if err != nil {
		return toolErr(err)
	}
	truncated := false
	if len(res.Text) > MaxDiffBytes {
		res.Text = strings.ToValidUTF8(res.Text[:MaxDiffBytes], "")
		truncated = true
	}
	out := map[string]any{"unified": res.Text, "stats": res.Stats, "identical": res.Identical, "truncated": truncated}
	if res.Identical {
		return mcp.TextResult("identical", out), nil
	}
	return mcp.TextResult(res.Text, out), nil
}

// ---- configuration management ---------------------------------------------

// ApprovalQueue is the approval store used for MCP config deploys.
type ApprovalQueue interface {
	Create(ctx context.Context, a contracts.Approval) (contracts.Approval, error)
	Get(ctx context.Context, id string) (contracts.Approval, error)
}

// Config returns the config tool group (list_config_snapshots,
// capture_config, preview_config_deploy, apply_config_deploy). Deploys from
// MCP always require an approved approval (ADR-024): without approval_id the
// tool queues one and returns approval_required.
func Config(svc ConfigService, store configmgmt.ConfigStore, approvals ApprovalQueue) mcp.ToolProvider {
	return &configTools{svc: svc, store: store, ap: approvals}
}

// ConfigService is the subset of *configmgmt.Service the tools use.
type ConfigService interface {
	StartCapture(ctx context.Context, req configmgmt.CaptureRequest) (configmgmt.Job, error)
	StartDeploy(ctx context.Context, req configmgmt.DeployRequest) (configmgmt.Job, error)
	Job(id string) (configmgmt.Job, error)
	WaitJob(ctx context.Context, id string) (configmgmt.Job, error)
	Preview(ctx context.Context, req configmgmt.PreviewRequest) (*configmgmt.Change, error)
	GetChange(ctx context.Context, id string) (*configmgmt.Change, error)
}

var _ ConfigService = (*configmgmt.Service)(nil)

type configTools struct {
	svc   ConfigService
	store configmgmt.ConfigStore
	ap    ApprovalQueue
}

const devProp = `"device_id":{"type":"string","minLength":1,"maxLength":128}`

func (t *configTools) Tools() []mcp.Tool {
	return []mcp.Tool{
		{
			Name: "list_config_snapshots", Title: "List captured configurations",
			Description: "List captured configuration snapshots of a device, newest first.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{` + devProp + `,"limit":{"type":"integer","minimum":1,"maximum":200,"default":50},"cursor":{"type":"string"}}}`),
			Annotations: readOnly, Handler: t.list,
		},
		{
			Name: "capture_config", Title: "Capture device configuration",
			Description: "Capture the running configuration of a device with its vendor procedure (risk-checked like any input). Returns a job; poll with get_config_job.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["device_id"],"properties":{` + devProp + `,"session_id":{"type":"string"},"vendor":{"type":"string"},"platform":{"type":"string"}}}`),
			Annotations: device, Handler: t.capture,
		},
		{
			Name: "get_config_job", Title: "Get config job",
			Description: "Get a configuration capture/deploy job.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["job_id"],"properties":{"job_id":{"type":"string","minLength":1},"wait_ms":{"type":"integer","minimum":0,"maximum":60000,"default":0}}}`),
			Annotations: readOnly, Handler: t.job,
		},
		{
			Name: "preview_config_deploy", Title: "Preview configuration deploy",
			Description: "Preview deploying a candidate configuration (by captured config_id or inline content): diff, exact commands, risk. Nothing is applied.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["device_id"],"properties":{` + devProp + `,"config_id":{"type":"string"},"content":{"type":"string","maxLength":4194304},"session_id":{"type":"string"},"vendor":{"type":"string"},"platform":{"type":"string"}}}`),
			Annotations: readOnly, Handler: t.preview,
		},
		{
			Name: "apply_config_deploy", Title: "Apply configuration deploy",
			Description: "Apply a previewed change (change_id). From MCP this always needs a human approval: the first call queues an approval and returns approval_required with approval_id; call again with approval_id once it is approved. Backup, verification and rollback run server-side.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["change_id"],"properties":{"change_id":{"type":"string","minLength":1},"approval_id":{"type":"string"}}}`),
			Annotations: device, Handler: t.apply,
		},
	}
}

func (t *configTools) list(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var a struct {
		DeviceID string `json:"device_id"`
		Limit    int    `json:"limit"`
		Cursor   string `json:"cursor"`
	}
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	if a.Limit <= 0 || a.Limit > 200 {
		a.Limit = 50
	}
	p, err := t.store.List(ctx, a.DeviceID, a.Cursor, a.Limit)
	if err != nil {
		return toolErr(err)
	}
	return jsonResult(p), nil
}

func (t *configTools) capture(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var a configmgmt.CaptureRequest
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	a.Principal = c.Principal
	j, err := t.svc.StartCapture(ctx, a)
	if err != nil {
		return toolErr(err)
	}
	return jsonResult(j), nil
}

func (t *configTools) job(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var a struct {
		JobID  string `json:"job_id"`
		WaitMS int    `json:"wait_ms"`
	}
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	if a.WaitMS > 0 {
		wctx, cancel := context.WithTimeout(ctx, time.Duration(min(a.WaitMS, 60000))*time.Millisecond)
		defer cancel()
		if j, err := t.svc.WaitJob(wctx, a.JobID); err == nil {
			return jsonResult(j), nil
		}
	}
	j, err := t.svc.Job(a.JobID)
	if err != nil {
		return toolErr(err)
	}
	return jsonResult(j), nil
}

func (t *configTools) preview(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var a configmgmt.PreviewRequest
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	if (a.ConfigID == "") == (a.Content == "") {
		return nil, mcp.InvalidParams("give exactly one of config_id or content")
	}
	a.Principal = c.Principal
	ch, err := t.svc.Preview(ctx, a)
	if err != nil {
		return toolErr(err)
	}
	return jsonResult(ch), nil
}

// ApprovalAction is the approval action for MCP config deploys.
const ApprovalAction = "config.apply"

func (t *configTools) apply(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var a struct {
		ChangeID   string `json:"change_id"`
		ApprovalID string `json:"approval_id"`
	}
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	if t.ap == nil {
		return toolErr(&contracts.Error{Code: contracts.ErrUnavailable, Message: "approval queue unavailable", Details: map[string]any{"component": "risk"}})
	}
	ch, err := t.svc.GetChange(ctx, a.ChangeID)
	if err != nil {
		return toolErr(err)
	}
	if a.ApprovalID == "" {
		ap, err := t.ap.Create(ctx, contracts.Approval{
			Source: contracts.SourceMCP, DeviceID: ch.DeviceID, SessionID: ch.SessionID, Action: ApprovalAction,
			RuleID: "config.apply from MCP", Command: fmt.Sprintf("deploy change %s (%d commands)", ch.ID, ch.Preview.CommandsTotal),
			Context: map[string]any{"change_id": ch.ID, "client_id": c.Principal.ClientID},
		})
		if err != nil {
			return toolErr(err)
		}
		return toolErr(&contracts.Error{Code: contracts.ErrApprovalRequired, Message: "configuration deploys from MCP require approval",
			Details: map[string]any{"approval_id": ap.ID, "expires_at": ap.ExpiresAt, "rule_id": ap.RuleID}})
	}
	ap, err := t.ap.Get(ctx, a.ApprovalID)
	if err != nil {
		return toolErr(err)
	}
	if ap.Action != ApprovalAction || fmt.Sprint(ap.Context["change_id"]) != ch.ID {
		return toolErr(contracts.Errf(contracts.ErrInvalid, "approval does not belong to this change"))
	}
	if ap.State != contracts.ApprovalApproved {
		return toolErr(&contracts.Error{Code: contracts.ErrApprovalRequired, Message: "approval is " + string(ap.State),
			Details: map[string]any{"approval_id": ap.ID, "state": ap.State}})
	}
	j, err := t.svc.StartDeploy(ctx, configmgmt.DeployRequest{ChangeID: ch.ID, ApprovalID: ap.ID, Principal: c.Principal})
	if err != nil {
		return toolErr(err)
	}
	return jsonResult(j), nil
}

// ---- logs, events, timeline -----------------------------------------------

// Logs returns list_events and get_timeline (either may be nil).
func Logs(ev events.EventStore, tl *timeline.Timeline) mcp.ToolProvider {
	return &logTools{ev: ev, tl: tl}
}

type logTools struct {
	ev events.EventStore
	tl *timeline.Timeline
}

func (t *logTools) Tools() []mcp.Tool {
	var out []mcp.Tool
	if t.ev != nil {
		out = append(out, mcp.Tool{
			Name: "list_events", Title: "List system events",
			Description: "List system events (audit, trigger, health, usb, lock, workflow, risk ...) newest first unless since is given.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{"category":{"type":"string"},"severity_min":{"type":"string","enum":["debug","info","notice","warning","error","critical"]},"session_id":{"type":"string"},"device_id":{"type":"string"},"since":{"type":"string","description":"event id cursor (exclusive)"},"limit":{"type":"integer","minimum":1,"maximum":500,"default":50}}}`),
			Annotations: readOnly, Handler: t.events,
		})
	}
	if t.tl != nil {
		out = append(out, mcp.Tool{
			Name: "get_timeline", Title: "Combined timeline",
			Description: "Merged chronological timeline of events, bookmarks and (if available) console/syslog summaries for a window.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{"since":{"type":"string","description":"RFC3339 or relative duration like -1h"},"until":{"type":"string"},"device_ids":{"type":"array","items":{"type":"string"},"maxItems":32},"session_ids":{"type":"array","items":{"type":"string"},"maxItems":32},"q":{"type":"string","maxLength":256},"limit":{"type":"integer","minimum":1,"maximum":1000,"default":200}}}`),
			Annotations: readOnly, Handler: t.timeline,
		})
	}
	return out
}

func (t *logTools) events(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var a struct {
		Category    string `json:"category"`
		SeverityMin string `json:"severity_min"`
		SessionID   string `json:"session_id"`
		DeviceID    string `json:"device_id"`
		Since       string `json:"since"`
		Limit       int    `json:"limit"`
	}
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	if a.Limit <= 0 || a.Limit > 500 {
		a.Limit = 50
	}
	if a.SeverityMin != "" && !events.ValidSeverity(a.SeverityMin) {
		return nil, mcp.InvalidParams("severity_min: unknown severity")
	}
	q := events.Query{Since: a.Since, Limit: a.Limit, Desc: a.Since == ""}
	q.Filter = buildFilter(a.Category, a.SeverityMin, a.SessionID, a.DeviceID)
	p, err := t.ev.Query(ctx, q)
	if err != nil {
		return toolErr(err)
	}
	return jsonResult(p), nil
}

func buildFilter(category, minSev, sessionID, deviceID string) events.Filter {
	f := events.Filter{MinSeverity: minSev, SessionID: sessionID, DeviceID: deviceID}
	if category != "" {
		f.Categories = strings.Split(category, ",")
	}
	return f
}

func parseTime(s string, now time.Time) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if d, err := time.ParseDuration(s); err == nil {
		return now.Add(d), nil
	}
	return time.Parse(time.RFC3339Nano, s)
}

func (t *logTools) timeline(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var a struct {
		Since      string   `json:"since"`
		Until      string   `json:"until"`
		DeviceIDs  []string `json:"device_ids"`
		SessionIDs []string `json:"session_ids"`
		Q          string   `json:"q"`
		Limit      int      `json:"limit"`
	}
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	from, err := parseTime(a.Since, now)
	if err != nil {
		return nil, mcp.InvalidParams("since: %v", err)
	}
	to, err := parseTime(a.Until, now)
	if err != nil {
		return nil, mcp.InvalidParams("until: %v", err)
	}
	if len(a.DeviceIDs) > 32 || len(a.SessionIDs) > 32 {
		return nil, mcp.InvalidParams("at most 32 device_ids/session_ids")
	}
	if a.Limit <= 0 || a.Limit > 1000 {
		a.Limit = 200
	}
	p, err := t.tl.Query(ctx, timeline.Query{From: from, To: to, DeviceIDs: a.DeviceIDs, SessionIDs: a.SessionIDs, Text: a.Q, Limit: a.Limit})
	if err != nil {
		return toolErr(err)
	}
	return jsonResult(p), nil
}

// ---- scripts --------------------------------------------------------------

// Scripts returns list_scripts, run_script and get_script_run.
func Scripts(r *script.Runner) mcp.ToolProvider { return &scriptTools{r: r} }

type scriptTools struct{ r *script.Runner }

func (t *scriptTools) Tools() []mcp.Tool {
	return []mcp.Tool{
		{
			Name: "list_scripts", Title: "List scripts",
			Description: "List the script library (id, name, description, language, typed params).",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"properties":{"q":{"type":"string","maxLength":128}}}`),
			Annotations: readOnly, Handler: t.list,
		},
		{
			Name: "run_script", Title: "Run script",
			Description: "Run a library script with params (sandboxed, bounded output). Waits up to wait_ms (≤ 60000) for completion; returns the run (stdout/stderr ≤ 16 KiB each).",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["script_id"],"properties":{"script_id":{"type":"string","minLength":1},"params":{"type":"object"},"wait_ms":{"type":"integer","minimum":0,"maximum":60000,"default":0}}}`),
			Annotations: device, Handler: t.run,
		},
		{
			Name: "get_script_run", Title: "Get script run",
			Description: "Get a script run by id.",
			InputSchema: schema(`{"type":"object","additionalProperties":false,"required":["script_run_id"],"properties":{"script_run_id":{"type":"string","minLength":1}}}`),
			Annotations: readOnly, Handler: t.get,
		},
	}
}

func (t *scriptTools) list(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var a struct {
		Q string `json:"q"`
	}
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	all, err := t.r.Store().List(ctx)
	if err != nil {
		return toolErr(err)
	}
	type item struct {
		ID          string          `json:"id"`
		Name        string          `json:"name"`
		Description string          `json:"description,omitempty"`
		Language    script.Language `json:"language"`
		Params      []script.Param  `json:"params,omitempty"`
	}
	out := []item{}
	q := strings.ToLower(a.Q)
	for _, s := range all {
		if q != "" && !strings.Contains(strings.ToLower(s.Name+" "+s.Description), q) {
			continue
		}
		out = append(out, item{s.ID, s.Name, s.Description, s.Language, s.Params})
		if len(out) >= MaxListItems {
			break
		}
	}
	return jsonResult(map[string]any{"items": out}), nil
}

func clip(s string) (string, bool) {
	if len(s) <= MaxOutputText {
		return s, false
	}
	return strings.ToValidUTF8(s[len(s)-MaxOutputText:], ""), true
}

func runView(r script.Run) map[string]any {
	so, st := clip(r.Stdout)
	se, et := clip(r.Stderr)
	m := map[string]any{"script_run_id": r.ID, "script_id": r.ScriptID, "state": r.State, "stdout": so, "stderr": se,
		"stdout_truncated": st || r.StdoutTruncated, "stderr_truncated": et || r.StderrTruncated}
	if r.ExitCode != nil {
		m["exit_code"] = *r.ExitCode
	}
	if r.Error != "" {
		m["error"] = r.Error
	}
	if r.Outputs != nil {
		m["outputs"] = r.Outputs
	}
	return m
}

func (t *scriptTools) run(ctx context.Context, c mcp.Call) (*mcp.Result, error) {
	var a struct {
		ScriptID string         `json:"script_id"`
		Params   map[string]any `json:"params"`
		WaitMS   int            `json:"wait_ms"`
	}
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	run, err := t.r.Start(context.WithoutCancel(ctx), a.ScriptID, a.Params, c.Principal)
	if err != nil {
		return toolErr(err)
	}
	if a.WaitMS > 0 {
		wctx, cancel := context.WithTimeout(ctx, min(time.Duration(a.WaitMS)*time.Millisecond, MaxScriptWait))
		defer cancel()
		if done, err := t.r.Wait(wctx, run.ID); err == nil {
			run = done
		} else if cur, gerr := t.r.Get(run.ID); gerr == nil {
			run = cur
		}
	}
	return jsonResult(runView(run)), nil
}

func (t *scriptTools) get(_ context.Context, c mcp.Call) (*mcp.Result, error) {
	var a struct {
		ID string `json:"script_run_id"`
	}
	if err := mcp.DecodeArgs(c.Args, &a); err != nil {
		return nil, err
	}
	r, err := t.r.Get(a.ID)
	if err != nil {
		return toolErr(err)
	}
	return jsonResult(runView(r)), nil
}
