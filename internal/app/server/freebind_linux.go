//go:build linux

package server

import "syscall"

// freebindControl sets IP_FREEBIND (and its IPv6 equivalent) so listeners
// can bind the management address before the interface has it.
func freebindControl(network, _ string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		if network == "tcp6" {
			// IPV6_FREEBIND = 78
			_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, 78, 1)
			return
		}
		serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_FREEBIND, 1)
	})
	if err != nil {
		return err
	}
	_ = serr // best effort: a kernel without IP_FREEBIND falls back to bind retry
	return nil
}
