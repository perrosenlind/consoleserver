package agentd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/usb"
)

func TestUSBServiceAdapter(t *testing.T) {
	sys := t.TempDir()
	if err := os.MkdirAll(filepath.Join(sys, "class", "tty"), 0o755); err != nil {
		t.Fatal(err)
	}
	sc := &usb.Scanner{SysRoot: sys}
	mon := &usb.Monitor{Scanner: sc}
	svc := usbService{mon: mon, id: &usb.Identifier{Scanner: sc, Adapters: mon.Adapters}}
	if n := svc.Topology(); n.Kind != "root" {
		t.Fatal("topology")
	}
	if err := svc.CheckIdentify("1-1.4"); !errors.Is(err, usb.ErrNotAdapter) {
		t.Fatal(err)
	}
	if err := svc.Identify(context.Background(), "1-1.4", time.Second); !errors.Is(err, usb.ErrNotAdapter) {
		t.Fatal(err)
	}
}
