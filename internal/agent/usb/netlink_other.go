//go:build !linux

package usb

import (
	"context"
	"errors"
)

// netlinkUevents is Linux-only; other platforms rely on periodic rescans.
func netlinkUevents(context.Context) (<-chan struct{}, error) {
	return nil, errors.New("netlink uevents not supported on this platform")
}
