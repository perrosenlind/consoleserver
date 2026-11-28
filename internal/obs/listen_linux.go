package obs

import "syscall"

func init() {
	freebind = func(network, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			if network == "tcp6" {
				// IPV6_FREEBIND = 78; best effort.
				_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, 78, 1)
			}
			serr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_FREEBIND, 1)
		})
		if err != nil {
			return err
		}
		if network == "tcp6" {
			return nil // IP_FREEBIND may be rejected on pure v6 sockets
		}
		return serr
	}
}
