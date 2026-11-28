package usb

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// usbDev is one USB device read from /sys/bus/usb/devices.
type usbDev struct {
	name     string // "usb1", "1-1", "1-1.4"
	dir      string
	bus      int
	hub      bool
	maxchild int
	attrs    map[string]string
}

func (s *Scanner) usbDevices() map[string]*usbDev {
	base := s.sys("bus", "usb", "devices")
	ents, _ := os.ReadDir(base)
	out := map[string]*usbDev{}
	for _, e := range ents {
		n := e.Name()
		if strings.Contains(n, ":") {
			continue // interface
		}
		dir, err := filepath.EvalSymlinks(filepath.Join(base, n))
		if err != nil {
			continue
		}
		d := &usbDev{name: n, dir: dir, attrs: map[string]string{}}
		for _, a := range []string{"idVendor", "idProduct", "product", "manufacturer", "serial", "speed", "busnum", "maxchild", "bDeviceClass"} {
			d.attrs[a] = readAttr(dir, a)
		}
		d.bus, _ = strconv.Atoi(d.attrs["busnum"])
		d.maxchild, _ = strconv.Atoi(d.attrs["maxchild"])
		d.hub = d.attrs["bDeviceClass"] == "09" || d.maxchild > 0
		out[n] = d
	}
	return out
}

// parentAndPort splits a USB device name: "1-1.4" -> ("1-1", 4);
// "1-1" -> ("usb1", 1). Root hubs return ok=false.
func parentAndPort(name string) (parent string, port int, ok bool) {
	bus, rest, found := strings.Cut(name, "-")
	if !found || rest == "" {
		return "", 0, false
	}
	if i := strings.LastIndexByte(rest, '.'); i >= 0 {
		p, err := strconv.Atoi(rest[i+1:])
		return bus + "-" + rest[:i], p, err == nil
	}
	p, err := strconv.Atoi(rest)
	return "usb" + bus, p, err == nil
}

// childName returns the device name at port n of hub parent.
func childName(parent string, n int) string {
	if strings.HasPrefix(parent, "usb") {
		return strings.TrimPrefix(parent, "usb") + "-" + strconv.Itoa(n)
	}
	return parent + "." + strconv.Itoa(n)
}

// portDisablePath returns the sysfs "disable" attribute of the hub port that
// the device `name` is attached to (kernel ABI: sysfs-bus-usb,
// /sys/bus/usb/devices/<hub>:<cfg>.<if>/<hub>-port<N>/disable; root hubs use
// "usbN-portM").
func (s *Scanner) portDisablePath(name string) (string, bool) {
	parent, port, ok := parentAndPort(name)
	if !ok {
		return "", false
	}
	m, _ := filepath.Glob(s.sys("bus", "usb", "devices", parent+":*", parent+"-port"+strconv.Itoa(port), "disable"))
	if len(m) == 0 {
		return "", false
	}
	sort.Strings(m)
	return m[0], true
}

// TopologyOptions annotates the tree.
type TopologyOptions struct {
	Adapters     []Adapter
	UnstablePort func(path string) bool
	UnstableKey  func(key string) bool
}

// Topology builds the USB tree: root -> root hubs (kind "hub") -> ports
// (kind "port") -> devices/hubs. Serial adapters get AdapterKey; a
// multi-interface adapter gets one child "device" node per extra interface.
func (s *Scanner) Topology(o TopologyOptions) contracts.USBNode {
	devs := s.usbDevices()
	byPath := map[string][]Adapter{}
	for _, a := range o.Adapters {
		if !a.Platform {
			byPath[a.Identity.USBPath] = append(byPath[a.Identity.USBPath], a)
		}
	}
	for _, as := range byPath {
		sort.Slice(as, func(i, j int) bool { return as[i].Identity.Interface < as[j].Identity.Interface })
	}
	unstPort := o.UnstablePort
	if unstPort == nil {
		unstPort = func(string) bool { return false }
	}
	unstKey := o.UnstableKey
	if unstKey == nil {
		unstKey = func(string) bool { return false }
	}
	var build func(d *usbDev) contracts.USBNode
	build = func(d *usbDev) contracts.USBNode {
		n := contracts.USBNode{
			Kind: "device", Path: d.name, Bus: d.bus,
			VendorID: d.attrs["idVendor"], ProductID: d.attrs["idProduct"], Product: d.attrs["product"],
			Manufacturer: d.attrs["manufacturer"], Serial: d.attrs["serial"], Speed: d.attrs["speed"],
		}
		if _, p, ok := parentAndPort(d.name); ok {
			n.Port = p
		}
		if as := byPath[d.name]; len(as) > 0 {
			n.AdapterKey = as[0].Identity.Key
			_, n.Identifiable = s.portDisablePath(d.name)
			for _, a := range as {
				if unstKey(a.Identity.Key) {
					n.Unstable = true
				}
			}
			if len(as) > 1 {
				for _, a := range as {
					n.Children = append(n.Children, contracts.USBNode{
						Kind: "device", Path: d.name + ":1." + strconv.Itoa(a.Identity.Interface), Bus: d.bus, Port: n.Port,
						VendorID: n.VendorID, ProductID: n.ProductID, AdapterKey: a.Identity.Key, Unstable: unstKey(a.Identity.Key),
					})
				}
			}
		}
		if d.hub {
			n.Kind = "hub"
			for i := 1; i <= d.maxchild; i++ {
				cp := childName(d.name, i)
				port := contracts.USBNode{Kind: "port", Path: cp, Bus: d.bus, Port: i, Unstable: unstPort(cp)}
				if c, ok := devs[cp]; ok {
					cn := build(c)
					port.Identifiable = cn.Identifiable
					port.Children = []contracts.USBNode{cn}
				}
				n.Children = append(n.Children, port)
			}
		}
		return n
	}
	root := contracts.USBNode{Kind: "root", Path: ""}
	var roots []string
	for name := range devs {
		if strings.HasPrefix(name, "usb") {
			roots = append(roots, name)
		}
	}
	sort.Slice(roots, func(i, j int) bool { return devs[roots[i]].bus < devs[roots[j]].bus })
	for _, r := range roots {
		root.Children = append(root.Children, build(devs[r]))
	}
	return root
}
