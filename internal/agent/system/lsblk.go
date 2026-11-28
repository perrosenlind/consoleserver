package system

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
)

// flexBool decodes lsblk booleans: true/false (util-linux ≥ 2.33) or "0"/"1".
type flexBool bool

func (b *flexBool) UnmarshalJSON(d []byte) error {
	switch strings.Trim(string(bytes.TrimSpace(d)), `"`) {
	case "true", "1":
		*b = true
	default:
		*b = false
	}
	return nil
}

// flexInt decodes numbers given as JSON numbers or strings ("123", "0B").
type flexInt int64

func (n *flexInt) UnmarshalJSON(d []byte) error {
	s := strings.Trim(string(bytes.TrimSpace(d)), `"`)
	if s == "" || s == "null" {
		*n = 0
		return nil
	}
	if v, err := strconv.ParseInt(s, 10, 64); err == nil {
		*n = flexInt(v)
		return nil
	}
	// Human-readable size (no -b): only zero vs non-zero matters to callers.
	digits := strings.TrimRight(s, "BKMGTPEi")
	if f, err := strconv.ParseFloat(digits, 64); err == nil && f > 0 {
		*n = 1
		return nil
	}
	*n = 0
	return nil
}

type lsblkDev struct {
	Name        string     `json:"name"`
	Path        string     `json:"path"`
	Type        string     `json:"type"`
	Size        flexInt    `json:"size"`
	FSType      string     `json:"fstype"`
	Label       string     `json:"label"`
	UUID        string     `json:"uuid"`
	PartUUID    string     `json:"partuuid"`
	MountPoint  string     `json:"mountpoint"`
	MountPoints []*string  `json:"mountpoints"`
	RM          flexBool   `json:"rm"`
	RO          flexBool   `json:"ro"`
	Tran        string     `json:"tran"`
	Model       string     `json:"model"`
	Serial      string     `json:"serial"`
	Rota        flexBool   `json:"rota"`
	DiscMax     flexInt    `json:"disc-max"`
	Hotplug     flexBool   `json:"hotplug"`
	Children    []lsblkDev `json:"children"`
}

// BlockDevice is one entry of GET /agent/v1/storage/devices.
type BlockDevice struct {
	Name        string   `json:"name"`
	Path        string   `json:"path"`
	Type        string   `json:"type"` // disk, part, ...
	Parent      string   `json:"parent,omitempty"`
	Size        int64    `json:"size"`
	FSType      string   `json:"fs_type,omitempty"`
	Label       string   `json:"label,omitempty"`
	UUID        string   `json:"uuid,omitempty"`
	PartUUID    string   `json:"partuuid,omitempty"`
	MountPoints []string `json:"mount_points"`
	Removable   bool     `json:"removable"`
	ReadOnly    bool     `json:"read_only"`
	Rotational  bool     `json:"rotational"`
	Hotplug     bool     `json:"hotplug"`
	Discard     bool     `json:"discard"` // TRIM supported (DISC-MAX > 0)
	Transport   string   `json:"transport,omitempty"`
	Model       string   `json:"model,omitempty"`
	Serial      string   `json:"serial,omitempty"`
	// Eligible: may be used as a usb/ssd storage target (external, has a
	// supported filesystem, not mounted elsewhere).
	Eligible bool     `json:"eligible"`
	Reason   string   `json:"reason,omitempty"`
	Hints    []string `json:"hints,omitempty"`
}

// MaxBlockDevices bounds the device list.
const MaxBlockDevices = 128

// BlockFSTypes are the filesystems csd mounts on usb/ssd targets.
var BlockFSTypes = []string{"ext4", "ext3", "ext2", "xfs", "btrfs", "f2fs", "vfat", "exfat"}

// posixFS have POSIX ownership (chown after mount; no uid=/gid= options).
var posixFS = []string{"ext4", "ext3", "ext2", "xfs", "btrfs", "f2fs"}

// LsblkArgs is the lsblk command line used for discovery.
var LsblkArgs = []string{"-J", "-b", "-o", "NAME,PATH,TYPE,SIZE,FSTYPE,LABEL,UUID,PARTUUID,MOUNTPOINTS,RM,RO,TRAN,MODEL,SERIAL,ROTA,DISC-MAX,HOTPLUG"}

// ParseLsblk flattens `lsblk -J` output. mntRoot is the csd mount root:
// devices mounted only below it are still eligible (they are csd targets).
func ParseLsblk(out []byte, mntRoot string) ([]BlockDevice, error) {
	var doc struct {
		BlockDevices []lsblkDev `json:"blockdevices"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, err
	}
	devs := []BlockDevice{}
	var walk func(d lsblkDev, parent *BlockDevice)
	walk = func(d lsblkDev, parent *BlockDevice) {
		if len(devs) >= MaxBlockDevices {
			return
		}
		b := BlockDevice{Name: d.Name, Path: d.Path, Type: d.Type, Size: int64(d.Size), FSType: d.FSType, Label: d.Label,
			UUID: d.UUID, PartUUID: d.PartUUID, Removable: bool(d.RM), ReadOnly: bool(d.RO), Rotational: bool(d.Rota),
			Hotplug: bool(d.Hotplug), Discard: d.DiscMax > 0, Transport: d.Tran, Model: strings.TrimSpace(d.Model),
			Serial: strings.TrimSpace(d.Serial), MountPoints: []string{}}
		if b.Path == "" && b.Name != "" {
			b.Path = "/dev/" + b.Name
		}
		for _, m := range d.MountPoints {
			if m != nil && *m != "" {
				b.MountPoints = append(b.MountPoints, *m)
			}
		}
		if d.MountPoint != "" && !slices.Contains(b.MountPoints, d.MountPoint) {
			b.MountPoints = append(b.MountPoints, d.MountPoint)
		}
		if parent != nil {
			b.Parent = parent.Name
			if b.Transport == "" {
				b.Transport = parent.Transport
			}
			b.Removable = b.Removable || parent.Removable
			b.Hotplug = b.Hotplug || parent.Hotplug
			if b.Model == "" {
				b.Model = parent.Model
			}
		}
		classify(&b, len(d.Children) > 0, mntRoot)
		devs = append(devs, b)
		for _, c := range d.Children {
			walk(c, &b)
		}
	}
	for _, d := range doc.BlockDevices {
		walk(d, nil)
	}
	return devs, nil
}

func external(b *BlockDevice) bool {
	return b.Transport == "usb" || b.Removable || b.Hotplug
}

func classify(b *BlockDevice, hasChildren bool, mntRoot string) {
	switch {
	case b.Type != "part" && b.Type != "disk":
		b.Reason = "not a disk or partition"
	case b.Type == "disk" && hasChildren:
		b.Reason = "disk is partitioned: use a partition"
	case !external(b):
		b.Reason = "internal device (only USB/removable devices can be targets)"
	case b.FSType == "":
		b.Reason = "no filesystem: csd never formats a device automatically"
	case !slices.Contains(BlockFSTypes, b.FSType):
		b.Reason = "unsupported filesystem " + b.FSType
	case b.UUID == "" && b.Label == "" && b.PartUUID == "":
		b.Reason = "no UUID or label to identify the device"
	default:
		for _, m := range b.MountPoints {
			if !strings.HasPrefix(m, mntRoot+"/") {
				b.Reason = "mounted outside csd at " + m
			}
		}
	}
	b.Eligible = b.Reason == ""
	if b.Type == "disk" && !external(b) {
		return
	}
	switch {
	case b.Discard:
		b.Hints = append(b.Hints, "TRIM supported: POST /agent/v1/storage/mounts/{id}/trim or enable fstrim.timer")
	case !b.Rotational && b.Transport == "usb":
		b.Hints = append(b.Hints, "TRIM not supported through this USB bridge")
	}
	if b.Rotational {
		b.Hints = append(b.Hints, "rotational disk: may spin down; prefer an SSD for logs and pcap")
	}
	if b.FSType == "vfat" || b.FSType == "exfat" {
		b.Hints = append(b.Hints, b.FSType+" has no POSIX ownership or journaling: ext4 is recommended")
	}
	if b.ReadOnly {
		b.Hints = append(b.Hints, "device is read-only: mount with read_only")
	}
}
