package wiring

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/api"
	"github.com/perrosenlind/consoleserver/internal/app/configmgmt"
	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/app/notify"
	"github.com/perrosenlind/consoleserver/internal/app/script"
	"github.com/perrosenlind/consoleserver/internal/app/transfer"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Glue adapters between feature packages. Each is small and stateless; the
// packages define the interfaces, this file only translates.

// eventSink publishes to the event store from the various EventSink shapes
// (workflow: Emit(e); configmgmt/storage: Emit(ctx, e) / func(e)).
type eventSink struct {
	pub events.Publisher
	log *slog.Logger
}

func (s eventSink) publish(ctx context.Context, e contracts.Event) {
	if s.pub == nil {
		return
	}
	if e.TS.IsZero() {
		e.TS = contracts.Now()
	}
	if e.Severity == "" {
		e.Severity = "info"
	}
	if _, err := s.pub.Publish(ctx, e); err != nil && s.log != nil {
		s.log.Warn("publish event", "type", e.Type, "err", err)
	}
}

// Emit implements workflow.EventSink.
func (s eventSink) Emit(e contracts.Event) { s.publish(context.Background(), e) }

// ctxSink implements configmgmt.EventSink.
type ctxSink struct{ eventSink }

// Emit implements configmgmt.EventSink.
func (s ctxSink) Emit(ctx context.Context, e contracts.Event) { s.publish(ctx, e) }

// eventRepo adapts an events.EventStore to api.EventRepo, so the built-in
// event endpoints and audit appends share the one store.
type eventRepo struct{ st events.EventStore }

func (r eventRepo) ListEvents(ctx context.Context, q api.EventQuery) ([]contracts.Event, error) {
	eq := events.Query{Since: q.Since, Limit: q.Limit}
	if q.Category != "" {
		eq.Filter.Categories = []string{q.Category}
	}
	p, err := r.st.Query(ctx, eq)
	return p.Items, err
}

func (r eventRepo) AppendEvent(ctx context.Context, e contracts.Event) (contracts.Event, error) {
	return r.st.Publish(ctx, e)
}

// deviceResolver implements workflow.DeviceResolver over the device/group
// repos and the broker.
type deviceResolver struct {
	devices api.DeviceRepo
	broker  contracts.Broker
	adapter api.AdapterRepo
}

func (d deviceResolver) LookupDevice(ctx context.Context, id string) (contracts.Device, error) {
	return d.devices.GetDevice(ctx, id)
}

func (d deviceResolver) GroupMembers(ctx context.Context, group string) ([]string, error) {
	var out []string
	q := api.ListQuery{Limit: 500}
	for {
		page, err := d.devices.ListDevices(ctx, group, q)
		if err != nil {
			return nil, err
		}
		for _, dv := range page {
			out = append(out, dv.ID)
		}
		if len(page) < q.Limit || len(out) >= 10000 {
			return out, nil
		}
		q.After = page[len(page)-1].ID
	}
}

// SessionsForDevice implements configmgmt.DeviceSessions: serial sessions
// on the device's adapters first, then SSH/Telnet sessions targeting it.
func (d deviceResolver) SessionsForDevice(ctx context.Context, deviceID string) ([]contracts.Session, error) {
	adapters := map[string]bool{}
	if d.adapter != nil {
		ads, err := d.adapter.ListAdapters(ctx, api.AdapterFilter{}, api.ListQuery{Limit: 1000})
		if err != nil {
			return nil, err
		}
		for _, a := range ads {
			if a.DeviceID == deviceID {
				adapters[a.ID] = true
			}
		}
	}
	ss, err := d.broker.ListSessions(ctx)
	if err != nil {
		return nil, err
	}
	var serial, other []contracts.Session
	for _, s := range ss {
		if s.State == contracts.SessionClosed {
			continue
		}
		switch {
		case s.Kind == contracts.KindSerial && adapters[s.Target]:
			serial = append(serial, s)
		case s.Kind != contracts.KindSerial && s.Target == deviceID:
			other = append(other, s)
		}
	}
	return append(serial, other...), nil
}

// SessionFor implements workflow.DeviceResolver: an existing session for the
// device, else a serial session opened on its first adapter.
func (d deviceResolver) SessionFor(ctx context.Context, deviceID string) (string, error) {
	ss, err := d.SessionsForDevice(ctx, deviceID)
	if err != nil {
		return "", err
	}
	if len(ss) > 0 {
		return ss[0].ID, nil
	}
	if d.adapter != nil {
		ads, err := d.adapter.ListAdapters(ctx, api.AdapterFilter{}, api.ListQuery{Limit: 1000})
		if err != nil {
			return "", err
		}
		for _, a := range ads {
			if a.DeviceID == deviceID {
				s, err := d.broker.OpenSession(ctx, contracts.OpenSessionRequest{Kind: contracts.KindSerial, Target: a.ID,
					Principal: contracts.Principal{Name: "workflow", Source: contracts.SourceWorkflow}})
				if err != nil {
					return "", err
				}
				return s.ID, nil
			}
		}
	}
	return "", &contracts.Error{Code: contracts.ErrNotFound, Message: "no session or adapter reaches device",
		Details: map[string]any{"device_id": deviceID}}
}

// GetDevice implements configmgmt.DeviceDirectory.
func (d deviceResolver) GetDevice(ctx context.Context, id string) (contracts.Device, error) {
	return d.devices.GetDevice(ctx, id)
}

// scriptRunner implements workflow.ScriptRunner on script.Runner.
type scriptRunner struct{ r *script.Runner }

func (s scriptRunner) RunScript(ctx context.Context, req workflow.ScriptRequest) (workflow.ScriptResult, error) {
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, req.Timeout)
		defer cancel()
	}
	run, err := s.r.Execute(ctx, req.ScriptID, req.Args, req.Principal)
	if err != nil {
		return workflow.ScriptResult{}, err
	}
	res := workflow.ScriptResult{Stdout: run.Stdout, Stderr: run.Stderr, Outputs: run.Outputs, ExitCode: -1}
	if run.ExitCode != nil {
		res.ExitCode = *run.ExitCode
	}
	if run.State != script.RunSucceeded && run.Error != "" {
		return res, contracts.Errf(contracts.ErrInternal, "script "+string(run.State)+": "+run.Error)
	}
	return res, nil
}

// transferRunner implements workflow.TransferRunner on the transfer job
// manager (bounded concurrency there).
type transferRunner struct{ jobs *transfer.JobManager }

func (t transferRunner) Transfer(ctx context.Context, req workflow.TransferRequest) (workflow.TransferResult, error) {
	if req.Password != "" {
		// Resolved plaintext secrets are not passed through the job
		// manager; workflows reference credentials by vault ref instead.
		return workflow.TransferResult{}, contracts.Errf(contracts.ErrInvalid, "transfer: pass credentials as a vault reference, not a resolved password")
	}
	r := transfer.Request{Protocol: transfer.Protocol(req.Protocol), Direction: transfer.Direction(req.Direction),
		Host: req.Host, Port: req.Port, RemotePath: req.RemotePath, LocalPath: req.LocalPath,
		Username: req.Username, Interface: req.Interface, Timeout: contracts.Duration(req.Timeout)}
	j, err := t.jobs.Submit(r, req.Principal.Source)
	if err != nil {
		return workflow.TransferResult{}, err
	}
	done, err := t.jobs.Wait(ctx, j.ID)
	if err != nil {
		_ = t.jobs.Cancel(j.ID)
		return workflow.TransferResult{}, err
	}
	if done.Error != nil {
		return workflow.TransferResult{}, done.Error
	}
	return workflow.TransferResult{LocalPath: req.LocalPath, Bytes: done.Bytes}, nil
}

// configManager implements workflow.ConfigManager and ConfigPreviewer on
// configmgmt.Service. Deploys from workflows run preview → deploy and wait.
type configManager struct {
	svc *configmgmt.Service
	// read loads a candidate file below the files root (files.Manager.ReadText).
	read func(ctx context.Context, path string) (string, error)
}

func (c configManager) Capture(ctx context.Context, req workflow.ConfigCaptureRequest) (workflow.ConfigCaptureResult, error) {
	m, err := c.svc.Capture(ctx, configmgmt.CaptureRequest{DeviceID: req.DeviceID, SessionID: req.SessionID, Principal: req.Principal})
	if err != nil {
		return workflow.ConfigCaptureResult{}, err
	}
	return workflow.ConfigCaptureResult{Path: m.Path, Size: m.Size, SHA256: m.SHA256}, nil
}

func (c configManager) preview(ctx context.Context, req workflow.ConfigDeployRequest) (*configmgmt.Change, error) {
	content, err := c.readCandidate(ctx, req.ConfigPath)
	if err != nil {
		return nil, err
	}
	return c.svc.Preview(ctx, configmgmt.PreviewRequest{DeviceID: req.DeviceID, SessionID: req.SessionID, Content: content, Principal: req.Principal})
}

func (c configManager) readCandidate(ctx context.Context, path string) (string, error) {
	if c.read == nil {
		return "", contracts.Errf(contracts.ErrUnavailable, "file reader not configured")
	}
	return c.read(ctx, strings.TrimPrefix(path, "/"))
}

func (c configManager) PreviewDeploy(ctx context.Context, req workflow.ConfigDeployRequest) (workflow.ConfigPreview, error) {
	ch, err := c.preview(ctx, req)
	if err != nil {
		return workflow.ConfigPreview{}, err
	}
	out := workflow.ConfigPreview{Diff: ch.Preview.Diff.Unified}
	for _, pc := range ch.Preview.Commands {
		out.Commands = append(out.Commands, pc.Command)
	}
	return out, nil
}

func (c configManager) Deploy(ctx context.Context, req workflow.ConfigDeployRequest) (workflow.ConfigDeployResult, error) {
	ch, err := c.preview(ctx, req)
	if err != nil {
		return workflow.ConfigDeployResult{}, err
	}
	j, err := c.svc.StartDeploy(ctx, configmgmt.DeployRequest{ChangeID: ch.ID, NoRollback: !req.Rollback, Principal: req.Principal})
	if err != nil {
		return workflow.ConfigDeployResult{}, err
	}
	j, err = c.svc.WaitJob(ctx, j.ID)
	if err != nil {
		return workflow.ConfigDeployResult{}, err
	}
	done, err := c.svc.GetChange(ctx, ch.ID)
	if err != nil {
		return workflow.ConfigDeployResult{}, err
	}
	res := workflow.ConfigDeployResult{BackupPath: done.Backup.ConfigID, Commands: done.Preview.CommandsTotal}
	if done.Deploy != nil {
		res.Applied = done.Deploy.Committed || done.Deploy.LinesSent > 0
	}
	if done.Verify != nil {
		res.Verified = done.Verify.OK
	}
	if done.Rollback != nil {
		res.RolledBack = done.Rollback.OK
	}
	if j.Error != nil {
		return res, j.Error
	}
	return res, nil
}

// workflowNotifier implements workflow.Notifier on notify.Service.
type workflowNotifier struct{ svc *notify.Service }

func (n workflowNotifier) Notify(ctx context.Context, m workflow.Notification) error {
	sev := m.Severity
	if sev == "" {
		sev = "info"
	}
	return n.svc.Notify(ctx, m.Channel, contracts.Event{TS: contracts.Now(), Category: "workflow", Type: "workflow.notify",
		Severity: sev, Message: strings.TrimSpace(m.Title + " " + m.Message), Data: m.Data})
}

// textReader adapts a reader-returning export into a string, bounded.
func readBounded(rc io.ReadCloser, max int64) (string, error) {
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, max+1))
	if err != nil {
		return "", err
	}
	if int64(len(b)) > max {
		return "", &contracts.Error{Code: contracts.ErrResourceLimit, Message: fmt.Sprintf("larger than %d bytes", max)}
	}
	return string(b), nil
}

// durationOr returns d or def when d is zero.
func durationOr(d, def time.Duration) time.Duration {
	if d <= 0 {
		return def
	}
	return d
}
