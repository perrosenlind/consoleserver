package obs

import (
	"context"
	"errors"
	"net"
	"syscall"
	"time"
)

// freebind is set by the platform file (IP_FREEBIND on Linux).
var freebind func(network, address string, c syscall.RawConn) error

// Listen opens a TCP listener on addr. On Linux it sets IP_FREEBIND so an
// address that is not configured yet at boot (DHCP, late interface) does not
// fail the start. If binding still fails with "address not available"
// (non-Linux, or FREEBIND refused) it retries until retryFor elapses or ctx
// is done.
func Listen(ctx context.Context, addr string, retryFor time.Duration) (net.Listener, error) {
	lc := net.ListenConfig{Control: freebind}
	deadline := time.Now().Add(retryFor)
	wait := 100 * time.Millisecond
	for {
		ln, err := lc.Listen(ctx, "tcp", addr)
		if err == nil {
			return ln, nil
		}
		if !errors.Is(err, syscall.EADDRNOTAVAIL) || time.Now().After(deadline) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-time.After(wait):
		}
		wait = min(wait*2, 2*time.Second)
	}
}
