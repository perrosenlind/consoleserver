//go:build linux

package usb

import (
	"context"
	"os"

	"golang.org/x/sys/unix"
)

// netlinkUevents subscribes to kernel KOBJECT_UEVENT broadcasts and signals
// (non-blocking, coalescing) on relevant ones.
func netlinkUevents(ctx context.Context) (<-chan struct{}, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_KOBJECT_UEVENT)
	if err != nil {
		return nil, err
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: 1}); err != nil {
		unix.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "netlink-uevent")
	out := make(chan struct{}, 1)
	go func() {
		<-ctx.Done()
		f.Close()
	}()
	go func() {
		defer close(out)
		buf := make([]byte, 16<<10)
		for {
			n, err := f.Read(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if err == unix.ENOBUFS { // overflow: we missed events, force a scan
					signal(out)
					continue
				}
				return
			}
			if relevantUevent(parseUevent(buf[:n])) {
				signal(out)
			}
		}
	}()
	return out, nil
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}
