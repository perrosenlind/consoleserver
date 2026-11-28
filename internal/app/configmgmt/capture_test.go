package configmgmt

import (
	"context"
	"flag"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

var update = flag.Bool("update", false, "update golden files")

type harness struct {
	t       *testing.T
	b       *fakeBroker
	svc     *Service
	configs *FSConfigStore
	changes *FileChangeStore
	ev      *fakeEvents
	sess    *fakeSessions
	tools   *fakeTools
	appr    *fakeApprovals
	cisco   *ciscoDev
	forti   *fortiDev
	deps    Deps
	cfg     Config
}

func testConfig() Config {
	return Config{Timeouts: Timeouts{Prompt: 2 * time.Second, Idle: 2 * time.Second, Capture: 5 * time.Second, Settle: 20 * time.Millisecond}}
}

// newHarness sets up a fake broker with sessions:
//
//	cisco-ser (serial) and cisco-ssh (ssh) → one Cisco device "r1"
//	fgt-ser (serial) and fgt-ssh (ssh)     → one FortiGate device "fgt1"
func newHarness(t *testing.T, mut ...func(*harness)) *harness {
	t.Helper()
	h := &harness{t: t, b: newFakeBroker(), ev: &fakeEvents{}, tools: &fakeTools{recv: 3}, appr: &fakeApprovals{}}
	h.cisco, h.forti = newCiscoDev(), newFortiDev()
	h.b.add("cisco-ser", contracts.KindSerial, newCiscoTerm(h.cisco))
	h.b.add("cisco-ssh", contracts.KindSSH, newCiscoTerm(h.cisco))
	h.b.add("fgt-ser", contracts.KindSerial, newFortiTerm(h.forti))
	h.b.add("fgt-ssh", contracts.KindSSH, newFortiTerm(h.forti))
	h.sess = &fakeSessions{m: map[string][]contracts.Session{
		"r1":   {h.b.session("cisco-ser"), h.b.session("cisco-ssh")},
		"fgt1": {h.b.session("fgt-ser"), h.b.session("fgt-ssh")},
	}}
	root := t.TempDir()
	var err error
	h.configs, err = NewFSConfigStore(filepath.Join(root, "files"))
	if err != nil {
		t.Fatal(err)
	}
	h.changes, err = NewFileChangeStore(filepath.Join(root, "changes"))
	if err != nil {
		t.Fatal(err)
	}
	h.deps = Deps{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Broker: h.b, Configs: h.configs, Changes: h.changes, Events: h.ev, Sessions: h.sess, Tools: h.tools, Approvals: h.appr}
	h.cfg = testConfig()
	for _, m := range mut {
		m(h)
	}
	h.svc, err = New(h.deps, h.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(h.svc.Close)
	return h
}

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func (h *harness) content(id string) string {
	rc, err := h.configs.Open(context.Background(), id)
	if err != nil {
		h.t.Fatal(err)
	}
	defer rc.Close()
	b, _ := io.ReadAll(rc)
	return string(b)
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden (run with -update): %v", err)
	}
	if string(want) != got {
		t.Errorf("%s mismatch\n--- want\n%s\n--- got\n%s", name, want, got)
	}
}

// assertClean checks that terminal noise is gone, independent of the golden.
func assertClean(t *testing.T, got string, prompts ...string) {
	t.Helper()
	for _, bad := range []string{"\x1b", "\r", "\b", "--More--", "show running-config", "show full-configuration", "terminal length", "set output standard"} {
		if strings.Contains(got, bad) {
			t.Errorf("capture contains noise %q", bad)
		}
	}
	for _, ln := range strings.Split(got, "\n") {
		for _, p := range prompts {
			if strings.TrimSpace(ln) == p {
				t.Errorf("capture contains prompt line %q", ln)
			}
		}
	}
	if !strings.HasSuffix(got, "\n") || strings.HasPrefix(got, "\n") {
		t.Errorf("capture should start with content and end with exactly a newline")
	}
}

func TestCaptureGolden(t *testing.T) {
	cases := []struct {
		name, device, session, vendor, golden string
		pagerOn                               bool
		prompts                               []string
		first, last                           string
	}{
		{"cisco-serial", "r1", "cisco-ser", "cisco", "cisco_capture.golden", false, []string{"R1#"}, "!", "end"},
		{"cisco-serial-pager", "r1", "cisco-ser", "cisco", "cisco_capture.golden", true, []string{"R1#"}, "!", "end"},
		{"cisco-ssh", "r1", "cisco-ssh", "Cisco Systems", "cisco_capture.golden", false, []string{"R1#"}, "!", "end"},
		{"fortigate-serial", "fgt1", "fgt-ser", "fortinet", "fortigate_capture.golden", false, []string{"FGT-LAB-A #"}, "#config-version", "end"},
		{"fortigate-pager", "fgt1", "fgt-ser", "FortiGate", "fortigate_capture.golden", true, []string{"FGT-LAB-A #"}, "#config-version", "end"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t)
			h.cisco.ignorePager, h.forti.ignorePager = tc.pagerOn, tc.pagerOn
			m, err := h.svc.Capture(ctxT(t), CaptureRequest{DeviceID: tc.device, SessionID: tc.session, Vendor: tc.vendor, Principal: contracts.Principal{Name: "tester", Source: contracts.SourceREST}})
			if err != nil {
				t.Fatal(err)
			}
			got := h.content(m.ID)
			golden(t, tc.golden, got)
			assertClean(t, got, tc.prompts...)
			lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
			if !strings.HasPrefix(lines[0], tc.first) || lines[len(lines)-1] != tc.last {
				t.Errorf("first/last line = %q/%q", lines[0], lines[len(lines)-1])
			}
			if m.Reason != ReasonManual || m.DeviceID != tc.device || m.SessionID != tc.session || m.SHA256 == "" || m.CapturedBy != "tester" {
				t.Errorf("bad meta %+v", m)
			}
			wantMethod := h.b.session(tc.session).Kind
			if m.Method != wantMethod {
				t.Errorf("method = %s, want %s", m.Method, wantMethod)
			}
			if !strings.HasPrefix(m.Path, "configs/"+tc.device+"/") || !strings.HasSuffix(m.Path, "-manual.conf") {
				t.Errorf("path = %s", m.Path)
			}
			if tc.pagerOn && !strings.Contains(h.b.sentText(tc.session), " ") {
				t.Error("pager was never answered")
			}
			if h.b.session(tc.session).TXMode != contracts.TXShared {
				t.Error("capture must not change TX mode")
			}
			found := false
			for _, ty := range h.ev.types() {
				found = found || ty == "config.captured"
			}
			if !found {
				t.Error("no config.captured event")
			}
		})
	}
}

func TestCaptureDefaultsFromDirectoryAndSessions(t *testing.T) {
	h := newHarness(t, func(h *harness) {
		h.deps.Devices = fakeDevices{m: map[string]contracts.Device{"r1": {ID: "r1", Inventory: contracts.DeviceInventory{Vendor: contracts.InventoryField{Value: "cisco"}}}}}
	})
	m, err := h.svc.Capture(ctxT(t), CaptureRequest{DeviceID: "r1", Reason: ReasonScheduled})
	if err != nil {
		t.Fatal(err)
	}
	if m.SessionID != "cisco-ser" || m.Vendor != "cisco" || m.Reason != ReasonScheduled {
		t.Errorf("meta %+v", m)
	}
}

func TestCaptureErrors(t *testing.T) {
	cases := []struct {
		name string
		mut  func(h *harness)
		req  CaptureRequest
		code contracts.ErrorCode
		msg  string
	}{
		{"bad device id", nil, CaptureRequest{DeviceID: "../x", SessionID: "cisco-ser", Vendor: "cisco"}, contracts.ErrInvalid, "device_id"},
		{"bad reason", nil, CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco", Reason: "candidate"}, contracts.ErrInvalid, "reason"},
		{"unknown vendor", nil, CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "acme"}, contracts.ErrNotFound, "acme"},
		{"no vendor", nil, CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser"}, contracts.ErrInvalid, "vendor"},
		{"unknown session", nil, CaptureRequest{DeviceID: "r1", SessionID: "nope", Vendor: "cisco"}, contracts.ErrNotFound, "session"},
		{"no session", func(h *harness) { h.deps.Sessions = nil }, CaptureRequest{DeviceID: "r1", Vendor: "cisco"}, contracts.ErrInvalid, "session_id"},
		{"cli error", func(h *harness) { h.cisco.showFails = true }, CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco"}, contracts.ErrInvalid, "CLI error"},
		{"attach fails", func(h *harness) { h.b.attachErr = contracts.Errf(contracts.ErrUnavailable, "down") }, CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco"}, contracts.ErrUnavailable, "attach"},
		{"mute device (TX echo frames ignored)", func(h *harness) { h.b.sessions["cisco-ser"].term.(*ciscoTerm).l.mute = true }, CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco"}, contracts.ErrUnavailable, "no CLI prompt"},
		{"wrong vendor procedure", nil, CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "juniper"}, contracts.ErrInvalid, "does not look like"},
		{"size cap", func(h *harness) { h.cfg.MaxCaptureBytes = 200 }, CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco"}, contracts.ErrResourceLimit, "exceeds"},
		{"gap invalidates", func(h *harness) { h.b.sessions["cisco-ser"].gapAfterBytes = 300 }, CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco"}, contracts.ErrUnavailable, "gap"},
		{"shell session", func(h *harness) { h.b.add("sh", contracts.KindShell, newCiscoTerm(h.cisco)) }, CaptureRequest{DeviceID: "r1", SessionID: "sh", Vendor: "cisco"}, contracts.ErrInvalid, "serial, SSH"},
		{"send denied", func(h *harness) {
			h.b.sendErr = func(string, string) error { return contracts.Errf(contracts.ErrTXDenied, "nope") }
		}, CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco"}, contracts.ErrTXDenied, "send"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, func(h *harness) {
				if tc.mut != nil {
					tc.mut(h)
				}
				h.cfg.Timeouts.Prompt = 300 * time.Millisecond
			})
			_, err := h.svc.Capture(ctxT(t), tc.req)
			if err == nil {
				t.Fatal("expected error")
			}
			if errCode(err) != tc.code || !strings.Contains(err.Error(), tc.msg) {
				t.Errorf("err = %v (code %s), want %s containing %q", err, errCode(err), tc.code, tc.msg)
			}
			p, _ := h.configs.List(context.Background(), "", "", 0)
			if len(p.Items) != 0 {
				t.Error("failed capture must not be stored")
			}
			ents, _ := os.ReadDir(h.configs.TempDir())
			if len(ents) != 0 {
				t.Errorf("temp files left behind: %d", len(ents))
			}
		})
	}
}

func TestCaptureSizeCapSendsAbort(t *testing.T) {
	h := newHarness(t, func(h *harness) { h.cfg.MaxCaptureBytes = 200 })
	h.cisco.ignorePager = true
	_, err := h.svc.Capture(ctxT(t), CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco"})
	if errCode(err) != contracts.ErrResourceLimit {
		t.Fatalf("err = %v", err)
	}
	if !strings.HasSuffix(h.b.sentText("cisco-ser"), "\x03") {
		t.Errorf("abort sequence not sent: %q", h.b.sentText("cisco-ser"))
	}
}

func TestCaptureDeviceGone(t *testing.T) {
	h := newHarness(t, func(h *harness) { h.cfg.Timeouts.Prompt = 300 * time.Millisecond })
	h.b.sessions["cisco-ser"].term.(*ciscoTerm).l.mute = true
	// Emit the event after attach, from the first Send.
	h.b.sendErr = func(sid, _ string) error {
		go h.b.event(sid, contracts.EvDeviceGone)
		return nil
	}
	_, err := h.svc.Capture(ctxT(t), CaptureRequest{DeviceID: "r1", SessionID: "cisco-ser", Vendor: "cisco"})
	if err == nil || !strings.Contains(err.Error(), "disconnected") {
		t.Fatalf("err = %v", err)
	}
}
