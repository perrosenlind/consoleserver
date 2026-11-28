//go:build linux

package tools

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// bindControl returns a socket Control hook applying SO_BINDTODEVICE.
func bindControl(iface string) (func(network, address string, c syscall.RawConn) error, error) {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
		}); err != nil {
			return err
		}
		return serr
	}, nil
}

// openICMP opens a raw ICMP/ICMPv6 socket (the agent runs as root),
// bound to iface when given.
func openICMP(ctx context.Context, ipv6 bool, iface string) (PacketConn, error) {
	lc := net.ListenConfig{}
	if iface != "" {
		ctl, _ := bindControl(iface)
		lc.Control = ctl
	}
	network, addr := "ip4:icmp", "0.0.0.0"
	if ipv6 {
		network, addr = "ip6:ipv6-icmp", "::"
	}
	pc, err := lc.ListenPacket(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	return &netPacketConn{pc: pc}, nil
}
