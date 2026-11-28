//go:build linux

package usb

import (
	"context"
	"errors"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Opens a real (read-only) uevent socket; nothing is written to hardware.
func TestNetlinkUeventsCloseOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := netlinkUevents(ctx)
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EPROTONOSUPPORT) || errors.Is(err, unix.EACCES) {
			t.Skip("netlink not permitted:", err)
		}
		t.Fatal(err)
	}
	cancel()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("channel not closed after cancel")
		}
	}
}

func TestSignalCoalesces(t *testing.T) {
	c := make(chan struct{}, 1)
	signal(c)
	signal(c) // must not block
	if len(c) != 1 {
		t.Fatal("not coalesced")
	}
}
