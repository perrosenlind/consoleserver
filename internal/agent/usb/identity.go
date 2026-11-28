// Package usb discovers serial adapters and the USB topology from sysfs,
// derives persistent adapter identities, watches hotplug (netlink uevents on
// Linux plus a periodic rescan), detects unstable adapters/hub ports and
// implements Identify via the kernel's per-port "disable" attribute.
//
// Identity keys (contracts.AdapterIdentity.Key), derived deterministically:
//
//   - "usb-serial:<vid>:<pid>:<serial>[:<if>]" when the USB device has a
//     usable serial number (non-empty, not a known placeholder such as
//     "0000", and not shared by two attached devices with the same vid:pid).
//   - "usb-path:<vid>:<pid>:<usbpath>[:<if>]" otherwise (usbpath like 1-1.4).
//   - "platform:<device>" for on-board UARTs, where <device> is the platform
//     device name (e.g. "3f201000.serial").
//
// ":<if>" is appended iff bInterfaceNumber != 0, so single-interface chips
// keep a short key and every port of a multi-port chip is distinct. Serial
// strings are sanitised to [A-Za-z0-9._-]; keys never contain '/'.
package usb

import (
	"strconv"
	"strings"
)

// bogusSerials are placeholder serial numbers shipped by cheap adapters.
var bogusSerials = map[string]bool{
	"0123456789": true, "123456789": true, "1234567890": true,
	"0123456789ABCDEF": true, "123456789ABCDEF": true, "0123456789ABCDEF0": true,
	"NONE": true, "N/A": true, "NA": true, "SERIAL": true, "DEFAULT": true,
}

// usableSerial reports whether s plausibly identifies one physical unit.
func usableSerial(s string) bool {
	s = strings.TrimSpace(s)
	if len(s) < 2 {
		return false
	}
	if bogusSerials[strings.ToUpper(s)] {
		return false
	}
	// All the same character ("0000", "FFFFFFFF", "1111") is a placeholder.
	same := true
	for i := 1; i < len(s); i++ {
		if s[i] != s[0] {
			same = false
			break
		}
	}
	return !same
}

// sanitize maps s to the key-safe alphabet [A-Za-z0-9._-].
func sanitize(s string) string {
	s = strings.TrimSpace(s)
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-':
		default:
			b[i] = '_'
		}
	}
	return string(b)
}

// USBKey derives the identity key of a USB serial interface. useSerial must
// be false if the serial is unusable or ambiguous.
func USBKey(vid, pid, serial, usbPath string, iface int, useSerial bool) string {
	vid, pid = strings.ToLower(sanitize(vid)), strings.ToLower(sanitize(pid))
	var k string
	if useSerial {
		k = "usb-serial:" + vid + ":" + pid + ":" + sanitize(serial)
	} else {
		k = "usb-path:" + vid + ":" + pid + ":" + sanitize(usbPath)
	}
	if iface != 0 {
		k += ":" + strconv.Itoa(iface)
	}
	return k
}

// PlatformKey derives the identity key of an on-board UART.
func PlatformKey(device string) string { return "platform:" + sanitize(device) }
