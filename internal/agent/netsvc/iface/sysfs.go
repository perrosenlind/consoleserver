package iface

import (
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
)

// Kind classifies a network interface.
type Kind string

const (
	KindEthernet    Kind = "ethernet"
	KindWiFi        Kind = "wifi"
	KindUSBEthernet Kind = "usb-ethernet"
	KindVLAN        Kind = "vlan"
	KindBridge      Kind = "bridge"
	KindLoopback    Kind = "loopback"
	KindOther       Kind = "other"
)

// DefaultSysClassNet is the sysfs directory of network interfaces.
const DefaultSysClassNet = "/sys/class/net"

// onboardUSBDrivers are USB NIC drivers used for the built-in Ethernet port
// of Raspberry Pi boards (eth0 on Pi 1-3B+ hangs off the internal USB hub).
// Such ports are reported as KindEthernet (with their USB path still set).
var onboardUSBDrivers = map[string]bool{"smsc95xx": true, "lan78xx": true}

var usbPathRE = regexp.MustCompile(`^\d+-\d+(\.\d+)*$`)

// sysInfo is what sysfs tells us about a link.
type sysInfo struct {
	Kind      Kind
	Driver    string
	USBPath   string
	SpeedMbps int
}

// usbPathFrom extracts the USB port path ("1-1.4") from a resolved sysfs
// device path such as
// ../../devices/platform/soc/3f980000.usb/usb1/1-1/1-1.4/1-1.4:1.0/net/eth1.
// It returns "" when the device is not on USB.
func usbPathFrom(devPath string) string {
	if !strings.Contains(devPath, "/usb") {
		return ""
	}
	last := ""
	for _, seg := range strings.Split(devPath, "/") {
		if usbPathRE.MatchString(seg) {
			last = seg
		}
	}
	return last
}

// classify inspects sysfs (through fs) for link l. root is the
// /sys/class/net directory.
func classify(fs sys.FS, root string, l sys.Link) sysInfo {
	dir := path.Join(root, l.Name)
	var si sysInfo
	if drv, err := fs.Readlink(path.Join(dir, "device", "driver")); err == nil {
		si.Driver = path.Base(drv)
	}
	if b, err := fs.ReadFile(path.Join(dir, "speed")); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && n > 0 {
			si.SpeedMbps = n
		}
	}
	if target, err := fs.Readlink(dir); err == nil {
		si.USBPath = usbPathFrom(target)
	}
	switch {
	case l.Loopback:
		si.Kind = KindLoopback
	case l.Type == "vlan":
		si.Kind = KindVLAN
	case l.Type == "bridge":
		si.Kind = KindBridge
	case sys.Exists(fs, path.Join(dir, "wireless")) || sys.Exists(fs, path.Join(dir, "phy80211")):
		si.Kind = KindWiFi
	case si.USBPath != "" && !onboardUSBDrivers[si.Driver]:
		si.Kind = KindUSBEthernet
	case l.Type == "device" || l.Type == "":
		if si.Driver == "" && si.USBPath == "" && !sys.Exists(fs, path.Join(dir, "device")) {
			si.Kind = KindOther // virtual device without hardware (dummy, tun via "device")
		} else {
			si.Kind = KindEthernet
		}
	default:
		si.Kind = KindOther
	}
	return si
}
