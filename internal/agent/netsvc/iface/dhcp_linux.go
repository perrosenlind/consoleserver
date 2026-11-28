//go:build linux

package iface

import (
	"context"
	"errors"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"
)

// nclientDHCP is the pure-Go nclient4 based DHCPClient. Each operation
// opens its own raw socket bound to the interface and closes it afterwards,
// so no socket is held between renewals.
type nclientDHCP struct{}

// NewDHCPClient returns the platform DHCP client (nil where unsupported).
func NewDHCPClient() DHCPClient { return nclientDHCP{} }

func (nclientDHCP) client(iface string) (*nclient4.Client, error) {
	return nclient4.New(iface, nclient4.WithTimeout(5*time.Second), nclient4.WithRetry(3))
}

func (c nclientDHCP) Acquire(ctx context.Context, iface string) (Lease, error) {
	cl, err := c.client(iface)
	if err != nil {
		return Lease{}, err
	}
	defer cl.Close()
	nl, err := cl.Request(ctx)
	if err != nil {
		return Lease{}, err
	}
	l, err := leaseFromACK(nl.ACK, time.Now().UTC())
	l.raw = nl
	return l, err
}

func (c nclientDHCP) Renew(ctx context.Context, iface string, old Lease) (Lease, error) {
	raw, ok := old.raw.(*nclient4.Lease)
	if !ok {
		return Lease{}, errors.New("dhcp: lease has no handle")
	}
	cl, err := c.client(iface)
	if err != nil {
		return Lease{}, err
	}
	defer cl.Close()
	nl, err := cl.Renew(ctx, raw)
	if err != nil {
		return Lease{}, err
	}
	l, err := leaseFromACK(nl.ACK, time.Now().UTC())
	l.raw = nl
	return l, err
}

func (c nclientDHCP) Release(iface string, old Lease) error {
	raw, ok := old.raw.(*nclient4.Lease)
	if !ok {
		return nil
	}
	cl, err := c.client(iface)
	if err != nil {
		return err
	}
	defer cl.Close()
	return cl.Release(raw)
}
