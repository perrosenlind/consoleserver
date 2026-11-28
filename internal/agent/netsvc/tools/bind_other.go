//go:build !linux

package tools

import (
	"context"
	"syscall"

	"golang.org/x/net/icmp"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
)

// bindControl: interface binding needs SO_BINDTODEVICE (Linux only).
func bindControl(string) (func(network, address string, c syscall.RawConn) error, error) {
	return nil, sys.ErrUnsupported
}

// openICMP uses unprivileged ICMP datagram sockets on non-Linux platforms
// (development only); interface binding is unsupported there.
func openICMP(_ context.Context, ipv6 bool, iface string) (PacketConn, error) {
	if iface != "" {
		return nil, sys.ErrUnsupported
	}
	network, addr := "udp4", "0.0.0.0"
	if ipv6 {
		network, addr = "udp6", "::"
	}
	pc, err := icmp.ListenPacket(network, addr)
	if err != nil {
		return nil, err
	}
	return &netPacketConn{pc: pc, udp: true}, nil
}
