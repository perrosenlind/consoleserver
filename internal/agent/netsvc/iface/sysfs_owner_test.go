package iface

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestUSBPathFrom(t *testing.T) {
	cases := []struct{ in, want string }{
		{"../../devices/platform/soc/3f980000.usb/usb1/1-1/1-1.4/1-1.4:1.0/net/eth1", "1-1.4"},
		{"../../devices/pci0000:00/0000:00:14.0/usb2/2-3/2-3:1.0/net/enx0200", "2-3"},
		{"../../devices/platform/soc/fe300000.mmcnr/net/wlan0", ""},
		{"../../devices/virtual/net/lo", ""},
		{"", ""},
	}
	for _, c := range cases {
		if got := usbPathFrom(c.in); got != c.want {
			t.Errorf("usbPathFrom(%q)=%q want %q", c.in, got, c.want)
		}
	}
}

func TestClassify(t *testing.T) {
	fs := systest.NewFS()
	fs.Symlink("/sys/class/net/eth0", "../../devices/platform/soc/x.usb/usb1/1-1/1-1.1/1-1.1:1.0/net/eth0")
	fs.Symlink("/sys/class/net/eth0/device/driver", "../drivers/lan78xx")
	fs.Symlink("/sys/class/net/eth1", "../../devices/platform/soc/x.usb/usb1/1-1/1-1.3/1-1.3:1.0/net/eth1")
	fs.Symlink("/sys/class/net/eth1/device/driver", "../drivers/r8152")
	fs.Set("/sys/class/net/eth1/speed", "1000")
	fs.Symlink("/sys/class/net/end0", "../../devices/platform/soc/fe300000.ethernet/net/end0")
	fs.Symlink("/sys/class/net/end0/device/driver", "../drivers/bcmgenet")
	fs.Set("/sys/class/net/end0/speed", "garbage")
	fs.Symlink("/sys/class/net/wlan1", "../../devices/platform/soc/x.usb/usb1/1-1/1-1.2/1-1.2:1.0/net/wlan1")
	fs.MkdirAll("/sys/class/net/wlan1/phy80211", 0o755)
	fs.Symlink("/sys/class/net/dummy0", "../../devices/virtual/net/dummy0")
	cases := []struct {
		link sys.Link
		kind Kind
		drv  string
		usb  string
		spd  int
	}{
		{sys.Link{Name: "lo", Loopback: true, Type: "device"}, KindLoopback, "", "", 0},
		{sys.Link{Name: "eth0", Type: "device"}, KindEthernet, "lan78xx", "1-1.1", 0},
		{sys.Link{Name: "eth1", Type: "device"}, KindUSBEthernet, "r8152", "1-1.3", 1000},
		{sys.Link{Name: "end0", Type: "device"}, KindEthernet, "bcmgenet", "", 0},
		{sys.Link{Name: "wlan1", Type: "device"}, KindWiFi, "", "1-1.2", 0},
		{sys.Link{Name: "eth0.10", Type: "vlan"}, KindVLAN, "", "", 0},
		{sys.Link{Name: "br0", Type: "bridge"}, KindBridge, "", "", 0},
		{sys.Link{Name: "dummy0", Type: "device"}, KindOther, "", "", 0},
		{sys.Link{Name: "wg0", Type: "wireguard"}, KindOther, "", "", 0},
	}
	for _, c := range cases {
		si := classify(fs, DefaultSysClassNet, c.link)
		if si.Kind != c.kind || si.Driver != c.drv || si.USBPath != c.usb || si.SpeedMbps != c.spd {
			t.Errorf("%s: got %+v want kind=%s drv=%s usb=%s spd=%d", c.link.Name, si, c.kind, c.drv, c.usb, c.spd)
		}
	}
}

func TestNMManaged(t *testing.T) {
	out := []byte("eth0:connected\nwlan0:unmanaged\nweird\\:name:disconnected\nlo:\nnocolon\n")
	cases := map[string]bool{"eth0": true, "wlan0": false, "weird:name": true, "lo": false, "eth9": false}
	for dev, want := range cases {
		if got := nmManaged(out, dev); got != want {
			t.Errorf("nmManaged(%s)=%v want %v", dev, got, want)
		}
	}
}

func TestNetworkdManaged(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"# comment\nADMIN_STATE=configured\nOPER_STATE=routable\n", true},
		{"ADMIN_STATE=configuring\n", true},
		{"ADMIN_STATE=unmanaged\n", false},
		{"OPER_STATE=routable\n", false},
		{"", false},
	}
	for _, c := range cases {
		if got := networkdManaged([]byte(c.in)); got != c.want {
			t.Errorf("networkdManaged(%q)=%v want %v", c.in, got, c.want)
		}
	}
}

func TestDetectOwner(t *testing.T) {
	eth1 := sys.Link{Index: 3, Name: "eth1"}
	cases := []struct {
		name  string
		setup func(e *env)
		link  sys.Link
		want  Owner
	}{
		{"none", func(e *env) {}, eth1, OwnerNone},
		{"loopback", func(e *env) { e.fs.Set("/run/dhcpcd/pid", "1") }, sys.Link{Name: "lo", Loopback: true}, OwnerNone},
		{"networkd", func(e *env) { e.fs.Set("/run/systemd/netif/links/3", "ADMIN_STATE=configured\n") }, eth1, OwnerNetworkd},
		{"networkd unmanaged", func(e *env) { e.fs.Set("/run/systemd/netif/links/3", "ADMIN_STATE=unmanaged\n") }, eth1, OwnerNone},
		{"dhcpcd per-iface", func(e *env) { e.fs.Set("/run/dhcpcd/eth1-4.pid", "1") }, eth1, OwnerDhcpcd},
		{"dhcpcd legacy", func(e *env) { e.fs.Set("/run/dhcpcd-eth1.pid", "1") }, eth1, OwnerDhcpcd},
		{"dhcpcd manager", func(e *env) { e.fs.Set("/run/dhcpcd/pid", "1") }, eth1, OwnerDhcpcd},
		{"nm managed", func(e *env) {
			e.fs.MkdirAll("/run/NetworkManager", 0o755)
			e.run.On("nmcli", systest.Output("eth1:connected\n"))
		}, eth1, OwnerNetworkManager},
		{"nm unmanaged", func(e *env) {
			e.fs.MkdirAll("/run/NetworkManager", 0o755)
			e.run.On("nmcli", systest.Output("eth1:unmanaged\n"))
		}, eth1, OwnerNone},
		{"nm fails", func(e *env) {
			e.fs.MkdirAll("/run/NetworkManager", 0o755)
			e.run.On("nmcli", systest.Fail(8, "nm not running"))
		}, eth1, OwnerNone},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			c.setup(e)
			if got := e.m.DetectOwner(context.Background(), c.link); got != c.want {
				t.Fatalf("got %q want %q", got, c.want)
			}
		})
	}
}

func TestTakeover(t *testing.T) {
	cases := []struct {
		owner Owner
		cmd   string
	}{
		{OwnerNetworkManager, "nmcli device set eth1 managed no"},
		{OwnerDhcpcd, "dhcpcd -k eth1"},
		{OwnerNetworkd, "networkctl reload"},
	}
	for _, c := range cases {
		t.Run(string(c.owner), func(t *testing.T) {
			e := newEnv(t)
			if err := e.m.takeover(context.Background(), "eth1", c.owner); err != nil {
				t.Fatal(err)
			}
			lines := e.run.CommandLines()
			if len(lines) != 1 || lines[0] != c.cmd {
				t.Fatalf("commands %v want %q", lines, c.cmd)
			}
			if c.owner == OwnerNetworkd {
				got, ok := e.fs.Get("/run/systemd/network/00-csd-eth1.network")
				if !ok || !strings.Contains(got, "Name=eth1") || !strings.Contains(got, "Unmanaged=yes") {
					t.Fatalf("networkd drop-in: %q", got)
				}
			}
		})
	}
	e := newEnv(t)
	if err := e.m.takeover(context.Background(), "eth1", OwnerNone); err != nil {
		t.Fatal(err)
	}
	if err := e.m.takeover(context.Background(), "eth1", Owner("bogus")); err == nil {
		t.Fatal("unknown owner accepted")
	}
	e.run.On("nmcli", systest.Fail(1, "boom"))
	err := e.m.takeover(context.Background(), "eth1", OwnerNetworkManager)
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrUnavailable {
		t.Fatalf("want unavailable, got %v", err)
	}
}

func TestCheckOwner(t *testing.T) {
	e := newEnv(t)
	e.fs.Set("/run/dhcpcd/eth1.pid", "1")
	l := sys.Link{Index: 3, Name: "eth1"}
	err := e.m.checkOwner(context.Background(), l, false)
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrConflict || ce.Details["owner"] != "dhcpcd" {
		t.Fatalf("want conflict with owner detail, got %v", err)
	}
	if err := e.m.checkOwner(context.Background(), l, true); err != nil {
		t.Fatal(err)
	}
	if got := e.run.CommandLines(); len(got) != 1 || got[0] != "dhcpcd -k eth1" {
		t.Fatalf("got %v", got)
	}
}
