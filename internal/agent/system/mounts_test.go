package system

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// lsblk -J -b output (util-linux 2.38 style: booleans, numbers, mountpoints).
const lsblkJSON = `{"blockdevices":[
 {"name":"mmcblk0","path":"/dev/mmcblk0","type":"disk","size":31914983424,"fstype":null,"label":null,"uuid":null,"partuuid":null,
  "mountpoints":[null],"rm":false,"ro":false,"tran":null,"model":null,"serial":"0x00000001","rota":false,"disc-max":4194304,"hotplug":false,
  "children":[
   {"name":"mmcblk0p1","path":"/dev/mmcblk0p1","type":"part","size":536870912,"fstype":"vfat","label":"bootfs","uuid":"0000-0001","partuuid":"00000001-01",
    "mountpoints":["/boot/firmware"],"rm":false,"ro":false,"tran":null,"model":null,"serial":null,"rota":false,"disc-max":4194304,"hotplug":false},
   {"name":"mmcblk0p2","path":"/dev/mmcblk0p2","type":"part","size":31378112512,"fstype":"ext4","label":"rootfs","uuid":"00000000-0000-4000-8000-000000000002","partuuid":"00000001-02",
    "mountpoints":["/"],"rm":false,"ro":false,"tran":null,"model":null,"serial":null,"rota":false,"disc-max":4194304,"hotplug":false}]},
 {"name":"sda","path":"/dev/sda","type":"disk","size":256060514304,"fstype":null,"label":null,"uuid":null,"partuuid":null,
  "mountpoints":[null],"rm":false,"ro":false,"tran":"usb","model":"Example SSD  ","serial":"FT000001","rota":false,"disc-max":0,"hotplug":true,
  "children":[
   {"name":"sda1","path":"/dev/sda1","type":"part","size":256059465728,"fstype":"ext4","label":"CSD-DATA","uuid":"8c1e0000-0000-4000-8000-000000000001","partuuid":"0a0b0c0d-01",
    "mountpoints":[null],"rm":false,"ro":false,"tran":null,"model":null,"serial":null,"rota":false,"disc-max":0,"hotplug":true}]},
 {"name":"sdb","path":"/dev/sdb","type":"disk","size":16008609792,"fstype":null,"label":null,"uuid":null,"partuuid":null,
  "mountpoints":[null],"rm":true,"ro":false,"tran":"usb","model":"Flash","serial":"FT000002","rota":false,"disc-max":0,"hotplug":true,
  "children":[
   {"name":"sdb1","path":"/dev/sdb1","type":"part","size":16007561216,"fstype":"vfat","label":"STICK","uuid":"ABCD-1234","partuuid":"0b0b0b0b-01",
    "mountpoints":["/media/stick"],"rm":true,"ro":false,"tran":null,"model":null,"serial":null,"rota":false,"disc-max":0,"hotplug":true},
   {"name":"sdb2","path":"/dev/sdb2","type":"part","size":1048576,"fstype":null,"label":null,"uuid":null,"partuuid":"0b0b0b0b-02",
    "mountpoints":[null],"rm":true,"ro":false,"tran":null,"model":null,"serial":null,"rota":false,"disc-max":0,"hotplug":true},
   {"name":"sdb3","path":"/dev/sdb3","type":"part","size":1048576,"fstype":"ntfs","label":"WIN","uuid":"0011","partuuid":"0b0b0b0b-03",
    "mountpoints":[null],"rm":true,"ro":true,"tran":null,"model":null,"serial":null,"rota":true,"disc-max":0,"hotplug":true}]},
 {"name":"sdc","path":"/dev/sdc","type":"disk","size":1000204886016,"fstype":"exfat","label":"BIG","uuid":"1234-ABCD","partuuid":null,
  "mountpoints":[null],"rm":false,"ro":true,"tran":"usb","model":"Disk","serial":"FT000003","rota":true,"disc-max":0,"hotplug":true},
 {"name":"sdd","path":"/dev/sdd","type":"disk","size":1000,"fstype":"ext4","label":null,"uuid":null,"partuuid":null,
  "mountpoints":[null],"rm":true,"ro":false,"tran":"usb","model":"NoID","serial":"FT000004","rota":false,"disc-max":1,"hotplug":true},
 {"name":"loop0","path":"/dev/loop0","type":"loop","size":1000,"fstype":"squashfs","mountpoints":["/snap"],"rm":false,"ro":true}
]}`

// Older util-linux: strings for booleans and sizes, single mountpoint.
const lsblkOld = `{"blockdevices":[
 {"name":"sda1","type":"part","size":"1000","fstype":"ext4","label":"X","uuid":"11","rm":"1","ro":"0","tran":"usb","rota":"0","disc-max":"0B","hotplug":"1","mountpoint":"/var/lib/csd/mnt/usb"},
 {"name":"sdb1","type":"part","size":"oops","fstype":"ext4","uuid":"22","rm":"1","disc-max":"512B","mountpoint":null}
]}`

func findDev(devs []BlockDevice, name string) BlockDevice {
	for _, d := range devs {
		if d.Name == name {
			return d
		}
	}
	return BlockDevice{}
}

func TestParseLsblk(t *testing.T) {
	devs, err := ParseLsblk([]byte(lsblkJSON), "/var/lib/csd/mnt")
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 12 {
		t.Fatalf("%d devices", len(devs))
	}
	tests := []struct {
		name     string
		eligible bool
		reason   string
	}{
		{"mmcblk0", false, "partitioned"},
		{"mmcblk0p1", false, "internal"},
		{"mmcblk0p2", false, "internal"},
		{"sda", false, "partitioned"},
		{"sda1", true, ""},
		{"sdb1", false, "mounted outside csd at /media/stick"},
		{"sdb2", false, "never formats"},
		{"sdb3", false, "unsupported filesystem ntfs"},
		{"sdc", true, ""},
		{"sdd", false, "no UUID"},
		{"loop0", false, "not a disk"},
	}
	for _, tt := range tests {
		d := findDev(devs, tt.name)
		if d.Eligible != tt.eligible || !strings.Contains(d.Reason, tt.reason) {
			t.Errorf("%s: eligible=%v reason=%q", tt.name, d.Eligible, d.Reason)
		}
	}
	sda1 := findDev(devs, "sda1")
	if sda1.Parent != "sda" || sda1.Transport != "usb" || sda1.Model != "Example SSD" || sda1.Size != 256059465728 || !sda1.Hotplug ||
		len(sda1.MountPoints) != 0 || !strings.Contains(strings.Join(sda1.Hints, "|"), "TRIM not supported") {
		t.Fatalf("%+v", sda1)
	}
	if sdc := findDev(devs, "sdc"); !sdc.ReadOnly || !sdc.Rotational || len(sdc.Hints) != 3 {
		t.Fatalf("%+v", sdc)
	}
	if sdd := findDev(devs, "sdd"); !sdd.Discard || !strings.Contains(sdd.Hints[0], "TRIM supported") {
		t.Fatalf("%+v", sdd)
	}
	if mm := findDev(devs, "mmcblk0"); len(mm.Hints) != 0 {
		t.Fatal("internal disk hints")
	}
	old, err := ParseLsblk([]byte(lsblkOld), "/var/lib/csd/mnt")
	if err != nil || len(old) != 2 {
		t.Fatal(old, err)
	}
	if d := old[0]; !d.Eligible || d.Path != "/dev/sda1" || d.Size != 1000 || !d.Removable || d.Discard || d.MountPoints[0] != "/var/lib/csd/mnt/usb" {
		t.Fatalf("%+v", d)
	}
	if d := old[1]; d.Size != 0 || !d.Discard {
		t.Fatalf("%+v", d)
	}
	if _, err := ParseLsblk([]byte("{"), ""); err == nil {
		t.Fatal("bad json")
	}
	var big strings.Builder
	big.WriteString(`{"blockdevices":[`)
	for i := 0; i < MaxBlockDevices+5; i++ {
		if i > 0 {
			big.WriteString(",")
		}
		big.WriteString(`{"name":"x","type":"disk"}`)
	}
	big.WriteString("]}")
	if d, _ := ParseLsblk([]byte(big.String()), ""); len(d) != MaxBlockDevices {
		t.Fatal(len(d))
	}
}

func TestBuildOptions(t *testing.T) {
	e, _ := newEnv(t)
	m := e.svc.mounts
	tests := []struct {
		kind, fs string
		user     []string
		ro       bool
		want     string
		err      bool
	}{
		{MountSMB, "cifs", nil, false, "nodev,nosuid,noexec,vers=3.0,uid=990,forceuid,gid=990,forcegid,file_mode=0640,dir_mode=0750", false},
		{MountSMB, "cifs", []string{"vers=3.1.1", "sec=ntlmssp", "seal", "ro"}, false, "nodev,nosuid,noexec,ro,vers=3.1.1,sec=ntlmssp,seal,uid=990,forceuid,gid=990,forcegid,file_mode=0640,dir_mode=0750", false},
		{MountNFS, "nfs4", []string{"vers=4.2", "timeo=100"}, true, "nodev,nosuid,noexec,ro,vers=4.2,timeo=100,soft,retrans=2", false},
		{MountUSB, "ext4", nil, false, "nodev,nosuid,noexec,noatime,commit=60", false},
		{MountSSD, "ext4", []string{"relatime", "errors=remount-ro"}, false, "nodev,nosuid,noexec,relatime,errors=remount-ro,commit=60", false},
		{MountUSB, "vfat", []string{"noatime", "nodev"}, false, "nodev,nosuid,noexec,noatime,uid=990,gid=990,fmask=0137,dmask=0027", false},
		{MountUSB, "xfs", nil, false, "nodev,nosuid,noexec,noatime", false},
		{MountSMB, "cifs", []string{"vers=1.0"}, false, "", true},
		{MountSMB, "cifs", []string{"password=x"}, false, "", true},
		{MountSMB, "cifs", []string{"uid=0"}, false, "", true},
		{MountNFS, "nfs4", []string{"exec"}, false, "", true},
		{MountNFS, "nfs4", []string{"timeo=abc"}, false, "", true},
		{MountNFS, "nfs4", []string{"noatime=1"}, false, "", true},
		{MountUSB, "ext4", []string{"suid"}, false, "", true},
		{MountUSB, "ext4", make([]string, maxMountOptions+1), false, "", true},
	}
	for i, tt := range tests {
		got, _, err := m.buildOptions(tt.kind, tt.user, tt.ro, tt.fs)
		if (err != nil) != tt.err {
			t.Errorf("%d: err %v", i, err)
			continue
		}
		if !tt.err && strings.Join(got, ",") != tt.want {
			t.Errorf("%d:\n got %s\nwant %s", i, strings.Join(got, ","), tt.want)
		}
	}
	e.svc.cfg.OwnerUID, e.svc.cfg.OwnerGID = 0, 0
	if got, _, _ := m.buildOptions(MountSMB, nil, false, "cifs"); strings.Contains(strings.Join(got, ","), "uid=") {
		t.Fatal(got)
	}
}

func TestMountValidate(t *testing.T) {
	e, _ := newEnv(t)
	m := e.svc.mounts
	good := map[string]MountRequest{
		"smb":  {Kind: MountSMB, Source: "//198.51.100.30/csd", Credentials: &Credentials{Username: "csd", Password: "p w"}},
		"nfs":  {Kind: MountNFS, Source: "198.51.100.30:/export/csd", MountPoint: "/var/lib/csd/mnt/nfs"},
		"nfs6": {Kind: MountNFS, Source: "[2001:db8::1]:/export"},
		"usb":  {Kind: MountUSB, Source: "UUID=8c1e0000-0000-4000-8000-000000000001"},
		"ssd":  {Kind: MountSSD, Source: "LABEL=CSD-DATA"},
	}
	for id, req := range good {
		if _, err := m.validate(id, req); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
	bad := []struct {
		id  string
		req MountRequest
	}{
		{"../x", MountRequest{Kind: MountNFS, Source: "h:/x"}},
		{"a", MountRequest{Kind: MountNFS, Source: "h:/x", MountPoint: "/mnt/a"}},
		{"a", MountRequest{Kind: "local", Source: ""}},
		{"a", MountRequest{Kind: MountSMB, Source: "//h/share,uid=0"}},
		{"a", MountRequest{Kind: MountSMB, Source: "\\\\h\\share"}},
		{"a", MountRequest{Kind: MountNFS, Source: "h:/x,exec"}},
		{"a", MountRequest{Kind: MountUSB, Source: "/etc/passwd"}},
		{"a", MountRequest{Kind: MountUSB, Source: "UUID=x;y"}},
		{"a", MountRequest{Kind: MountNFS, Source: "h:/x", Credentials: &Credentials{Username: "u"}}},
		{"a", MountRequest{Kind: MountSMB, Source: "//h/s", Credentials: &Credentials{Username: "u", Password: "a\nusername=root"}}},
		{"a", MountRequest{Kind: MountSMB, Source: "//h/s", Credentials: &Credentials{Password: "x"}}},
		{"a", MountRequest{Kind: MountSMB, Source: "//h/s", Credentials: &Credentials{Username: strings.Repeat("u", 300)}}},
		{"a", MountRequest{Kind: MountNFS, Source: "h:/x", Timeout: contracts.Duration(1)}},
	}
	for i, tt := range bad {
		if _, err := m.validate(tt.id, tt.req); errCode(err) != contracts.ErrInvalid {
			t.Errorf("%d: %v", i, err)
		}
	}
}

const findmntMounted = `{"filesystems":[{"target":"/var/lib/csd/mnt/%s","source":"src","fstype":"%s","options":"rw,nosuid,nodev,noexec","size":1000,"avail":50,"used":950}]}`

func mountedAt(id, fs string) systest.Handler {
	return systest.Output(strings.Replace(strings.Replace(findmntMounted, "%s", id, 1), "%s", fs, 1))
}

func TestMountSMBWithCredentials(t *testing.T) {
	e, ch := newEnv(t)
	var credSeen string
	var credMode uint32
	mounted := false
	var mu sync.Mutex
	ch.on("systemd-mount", func(c sys.Cmd) (sys.Result, error) {
		mu.Lock()
		defer mu.Unlock()
		credSeen, _ = e.fs.Get("/run/csd/agent/mnt/nas.cred")
		credMode = uint32(e.fs.Mode("/run/csd/agent/mnt/nas.cred"))
		mounted = true
		return sys.Result{}, nil
	})
	ch.on("findmnt", func(c sys.Cmd) (sys.Result, error) {
		mu.Lock()
		defer mu.Unlock()
		if mounted {
			return mountedAt("nas", "cifs")(c)
		}
		return sys.Result{}, &sys.ExitError{Cmd: "findmnt", ExitCode: 1}
	})
	req := MountRequest{Kind: MountSMB, Source: "//198.51.100.30/csd", Options: []string{"vers=3.1.1"}, Persist: true,
		Credentials: &Credentials{Username: "csd", Password: "s3cret", Domain: "LAB"}}
	rec := e.do("PUT", "/agent/v1/storage/mounts/nas", req)
	if rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "s3cret") {
		t.Fatal("password echoed")
	}
	res := decode[MountResult](t, rec)
	if !res.Changed || res.Status.State != "mounted" || res.Status.UsedPercent != 95 || res.Status.Marker != "ok" ||
		!res.Applied.HasCredentials || !strings.Contains(strings.Join(res.Status.Hints, ","), "low free space") {
		t.Fatalf("%+v", res)
	}
	if credSeen != "username=csd\npassword=s3cret\ndomain=LAB\n" || credMode != 0o600 {
		t.Fatalf("cred file %q mode %o", credSeen, credMode)
	}
	if _, ok := e.fs.Get("/run/csd/agent/mnt/nas.cred"); ok {
		t.Fatal("credentials file not wiped")
	}
	e.requireLine("systemd-mount --no-ask-password --fsck=no --collect --description=csd storage nas -t cifs " +
		"-o nodev,nosuid,noexec,vers=3.1.1,uid=990,forceuid,gid=990,forcegid,file_mode=0640,dir_mode=0750,credentials=/run/csd/agent/mnt/nas.cred " +
		"--property=TimeoutSec=30 //198.51.100.30/csd /var/lib/csd/mnt/nas")
	e.requireLine("findmnt -J -b -o TARGET,SOURCE,FSTYPE,OPTIONS,SIZE,AVAIL,USED --mountpoint /var/lib/csd/mnt/nas")
	if e.hasLine("chown csd:csd /var/lib/csd/mnt/nas") {
		t.Fatal("chown on cifs")
	}
	if b, _ := e.fs.Get("/var/lib/csd/mnt/nas/.csd-target"); b != "nas\n" {
		t.Fatal("marker", b)
	}
	// stored spec has no credentials
	sp, _ := e.svc.mounts.store.Get(mountKind, "nas")
	if strings.Contains(string(sp.Config), "s3cret") || !sp.Persistent {
		t.Fatal(string(sp.Config))
	}
	// idempotent re-PUT
	res2, err := e.svc.mounts.Mount(context.Background(), "nas", req)
	if err != nil || res2.Changed {
		t.Fatal(res2, err)
	}
	// different settings conflict
	req.Options = []string{"vers=3.0"}
	_, err = e.svc.mounts.Mount(context.Background(), "nas", req)
	wantCode(t, err, contracts.ErrConflict)
	// list / get
	l := decode[struct {
		Items []MountStatus `json:"items"`
	}](t, e.do("GET", "/agent/v1/storage/mounts", nil))
	if len(l.Items) != 1 || l.Items[0].ID != "nas" || !l.Items[0].Persist {
		t.Fatalf("%+v", l)
	}
	if rec := e.do("GET", "/agent/v1/storage/mounts/nas", nil); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	// unmount
	ch.on("systemd-umount", func(sys.Cmd) (sys.Result, error) { mu.Lock(); mounted = false; mu.Unlock(); return sys.Result{}, nil })
	if rec := e.do("DELETE", "/agent/v1/storage/mounts/nas", nil); rec.Code != 204 {
		t.Fatal(rec.Code, rec.Body)
	}
	e.requireLine("systemd-umount --no-ask-password /var/lib/csd/mnt/nas")
	if _, ok := e.svc.mounts.store.Get(mountKind, "nas"); ok {
		t.Fatal("spec kept")
	}
	if rec := e.do("GET", "/agent/v1/storage/mounts/nas", nil); rec.Code != 404 {
		t.Fatal(rec.Code)
	}
}

func TestMountFailures(t *testing.T) {
	e, ch := newEnv(t)
	ch.on("systemd-mount", systest.Fail(32, "mount error(13): Permission denied"))
	_, err := e.svc.mounts.Mount(context.Background(), "nas", MountRequest{Kind: MountSMB, Source: "//198.51.100.30/csd",
		Credentials: &Credentials{Username: "u", Password: "Permission"}})
	wantCode(t, err, contracts.ErrUnavailable)
	if strings.Contains(err.Error(), "Permission denied") {
		t.Fatal("password-like text must be masked:", err)
	}
	if _, ok := e.fs.Get("/run/csd/agent/mnt/nas.cred"); ok {
		t.Fatal("credentials kept after failure")
	}
	st, err := e.svc.mounts.Status(context.Background(), "nas")
	if err != nil || st.State != "error" || st.LastError == "" {
		t.Fatalf("%+v %v", st, err)
	}
	// guest smb
	ch.on("systemd-mount", systest.Output(""))
	if _, err := e.svc.mounts.Mount(context.Background(), "pub", MountRequest{Kind: MountSMB, Source: "//198.51.100.30/pub"}); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range e.lines() {
		if strings.Contains(l, "dir_mode=0750,guest --property") {
			found = true
		}
	}
	if !found {
		t.Fatal(e.lines())
	}
	// findmnt failures
	ch.on("findmnt", systest.Fail(2, "boom"))
	_, err = e.svc.mounts.Mount(context.Background(), "x", MountRequest{Kind: MountNFS, Source: "198.51.100.30:/x"})
	wantCode(t, err, contracts.ErrUnavailable)
	if st, _ := e.svc.mounts.Status(context.Background(), "x"); st.State != "error" {
		t.Fatal(st)
	}
	ch.on("findmnt", systest.Output("{"))
	if _, err := e.svc.mounts.probe(context.Background(), "/x"); err == nil {
		t.Fatal("bad json")
	}
	ch.on("findmnt", systest.Output(`{"filesystems":[{"target":"/other"}]}`))
	if f, err := e.svc.mounts.probe(context.Background(), "/x"); f != nil || err != nil {
		t.Fatal(f, err)
	}
	_, err = e.svc.mounts.Status(context.Background(), "../x")
	wantCode(t, err, contracts.ErrInvalid)
	wantCode(t, e.svc.mounts.Unmount(context.Background(), "../x", false), contracts.ErrInvalid)
	if rec := e.do("PUT", "/agent/v1/storage/mounts/x", "{"); rec.Code != 400 {
		t.Fatal(rec.Code)
	}
	// mkdir / cred write failure
	ch.on("findmnt", systest.Fail(1, ""))
	e.fs.FailWrite["/run/csd/agent/mnt/y.cred"] = errFake
	_, err = e.svc.mounts.Mount(context.Background(), "y", MountRequest{Kind: MountSMB, Source: "//h/s", Credentials: &Credentials{Username: "u"}})
	if err == nil {
		t.Fatal("cred write failure")
	}
}

var errFake = contracts.Errf(contracts.ErrInternal, "fake")

func TestMountBlockDevices(t *testing.T) {
	e, ch := newEnv(t)
	ch.on("lsblk", systest.Output(lsblkJSON))
	mounted := map[string]bool{}
	var mu sync.Mutex
	ch.on("systemd-mount", func(c sys.Cmd) (sys.Result, error) {
		mu.Lock()
		mounted[c.Args[len(c.Args)-1]] = true
		mu.Unlock()
		return sys.Result{}, nil
	})
	ch.on("findmnt", func(c sys.Cmd) (sys.Result, error) {
		mp := c.Args[len(c.Args)-1]
		mu.Lock()
		defer mu.Unlock()
		if mounted[mp] {
			id := strings.TrimPrefix(mp, "/var/lib/csd/mnt/")
			return mountedAt(id, "ext4")(c)
		}
		return sys.Result{}, &sys.ExitError{Cmd: "findmnt", ExitCode: 1}
	})
	rec := e.do("GET", "/agent/v1/storage/devices", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "FT000001") {
		t.Fatal(rec.Code)
	}
	e.requireLine("lsblk -J -b -o NAME,PATH,TYPE,SIZE,FSTYPE,LABEL,UUID,PARTUUID,MOUNTPOINTS,RM,RO,TRAN,MODEL,SERIAL,ROTA,DISC-MAX,HOTPLUG")
	res, err := e.svc.mounts.Mount(context.Background(), "ssd", MountRequest{Kind: MountSSD, Source: "UUID=8C1E0000-0000-4000-8000-000000000001", Persist: true})
	if err != nil {
		t.Fatal(err)
	}
	e.requireLine("systemd-mount --no-ask-password --fsck=no --collect --description=csd storage ssd -t ext4 -o nodev,nosuid,noexec,noatime,commit=60 " +
		"--property=TimeoutSec=30 /dev/disk/by-uuid/8c1e0000-0000-4000-8000-000000000001 /var/lib/csd/mnt/ssd")
	e.requireLine("chown csd:csd /var/lib/csd/mnt/ssd")
	e.requireLine("chmod 0750 /var/lib/csd/mnt/ssd")
	if res.Status.State != "mounted" || !res.Changed {
		t.Fatalf("%+v", res)
	}
	// read-only device forces ro (exfat by label, no marker written)
	res, err = e.svc.mounts.Mount(context.Background(), "big", MountRequest{Kind: MountUSB, Source: "LABEL=BIG"})
	if err != nil || !res.Applied.ReadOnly || len(res.Warnings) == 0 {
		t.Fatalf("%+v %v", res, err)
	}
	e.requireLine("systemd-mount --no-ask-password --fsck=no --collect --description=csd storage big -t exfat -o nodev,nosuid,noexec,ro,noatime,uid=990,gid=990,fmask=0137,dmask=0027 " +
		"--property=TimeoutSec=30 /dev/disk/by-uuid/1234-ABCD /var/lib/csd/mnt/big")
	if _, ok := e.fs.Get("/var/lib/csd/mnt/big/.csd-target"); ok {
		t.Fatal("marker written on read-only mount")
	}
	if st, _ := e.svc.mounts.Status(context.Background(), "big"); st.Marker != "missing" {
		t.Fatal(st.Marker)
	}
	// marker mismatch is reported
	e.fs.Set("/var/lib/csd/mnt/ssd/.csd-target", "other\n")
	if st, _ := e.svc.mounts.Status(context.Background(), "ssd"); st.Marker != "mismatch" {
		t.Fatal(st.Marker)
	}
	// ineligible / missing / mounted elsewhere
	for src, code := range map[string]contracts.ErrorCode{
		"LABEL=rootfs":         contracts.ErrInvalid,
		"PARTUUID=0b0b0b0b-02": contracts.ErrInvalid,
		"UUID=ABCD-1234":       contracts.ErrConflict,
		"UUID=ffffffff":        contracts.ErrNotFound,
		"/dev/sdb3":            contracts.ErrInvalid,
	} {
		_, err := e.svc.mounts.Mount(context.Background(), "z", MountRequest{Kind: MountUSB, Source: src})
		if errCode(err) != code {
			t.Errorf("%s: %v", src, err)
		}
	}
	// trim
	ch.on("fstrim", systest.Output("/var/lib/csd/mnt/ssd: 1 GiB (1073741824 bytes) trimmed\n"))
	rec = e.do("POST", "/agent/v1/storage/mounts/ssd/trim", nil)
	if tr := decode[TrimResult](t, rec); tr.TrimmedBytes != 1073741824 {
		t.Fatalf("%+v", tr)
	}
	e.requireLine("fstrim -v /var/lib/csd/mnt/ssd")
	ch.on("fstrim", systest.Fail(1, "the discard operation is not supported"))
	if _, err := e.svc.mounts.Trim(context.Background(), "ssd"); errCode(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
	// force unmount uses a lazy umount in a transient unit
	if err := e.svc.mounts.Unmount(context.Background(), "ssd", true); err != nil {
		t.Fatal(err)
	}
	e.requireLine("systemd-run --pipe --wait --collect --quiet --no-ask-password --unit=csd-umount-ssd.service -- umount -l /var/lib/csd/mnt/ssd")
	// lsblk failures
	ch.on("lsblk", systest.Fail(1, "x"))
	if rec := e.do("GET", "/agent/v1/storage/devices", nil); rec.Code != 503 {
		t.Fatal(rec.Code)
	}
	ch.on("lsblk", systest.Output("{"))
	if _, err := e.svc.Devices(context.Background()); errCode(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
}

func TestTrimGuards(t *testing.T) {
	e, ch := newEnv(t)
	_ = e.svc.mounts.store.Put(mountKind, "nas", true, MountSpec{ID: "nas", Kind: MountNFS, Source: "h:/x"})
	if _, err := e.svc.mounts.Trim(context.Background(), "nas"); errCode(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	ch.on("findmnt", mountedAt("nas", "nfs4"))
	if _, err := e.svc.mounts.Trim(context.Background(), "nas"); errCode(err) != contracts.ErrInvalid {
		t.Fatal(err)
	}
	if _, err := e.svc.mounts.Trim(context.Background(), "nope"); err == nil {
		t.Fatal("unknown")
	}
	// unmount busy
	ch.on("systemd-umount", systest.Fail(1, "target is busy"))
	wantCode(t, e.svc.mounts.Unmount(context.Background(), "nas", false), contracts.ErrConflict)
	ch.on("systemd-umount", systest.Fail(1, "other"))
	wantCode(t, e.svc.mounts.Unmount(context.Background(), "nas", false), contracts.ErrUnavailable)
}

func TestParseFstrim(t *testing.T) {
	if r := ParseFstrim([]byte("garbage")); r.TrimmedBytes != 0 || r.Output != "garbage" {
		t.Fatal(r)
	}
}

func TestMountRestore(t *testing.T) {
	e, ch := newEnv(t)
	m := e.svc.mounts
	raw, _ := json.Marshal(MountSpec{ID: "nas", Kind: MountSMB, Source: "//h/s", HasCredentials: true, Persist: true})
	if err := m.Restore(context.Background(), persist.Spec{ID: "nas", Kind: mountKind, Config: raw}); err != nil {
		t.Fatal(err)
	}
	if e.hasLine("systemd-mount") {
		t.Fatal("mounted without credentials")
	}
	_ = m.store.Put(mountKind, "nas", true, MountSpec{ID: "nas", Kind: MountSMB, Source: "//h/s", HasCredentials: true})
	if st, _ := m.Status(context.Background(), "nas"); st.State != "needs_credentials" {
		t.Fatal(st.State)
	}
	if err := m.Restore(context.Background(), persist.Spec{Config: []byte("{")}); err == nil {
		t.Fatal("bad json")
	}
	raw, _ = json.Marshal(MountSpec{ID: "bad id!", Kind: MountNFS, Source: "h:/x"})
	if err := m.Restore(context.Background(), persist.Spec{Config: raw}); err == nil {
		t.Fatal("invalid spec")
	}
	// temporary mount still mounted after agent restart is unmounted
	ch.on("findmnt", mountedAt("tmp", "nfs4"))
	if err := m.Cleanup(context.Background(), persist.Spec{ID: "tmp", Kind: mountKind}); err != nil {
		t.Fatal(err)
	}
	e.requireLine("systemd-umount --no-ask-password /var/lib/csd/mnt/tmp")
	// spec with corrupt config is skipped in List and Status still works
	_ = m.store.Put(mountKind, "junk", true, "not an object")
	if _, ok := m.spec("junk"); ok {
		t.Fatal("junk decoded")
	}
}

func TestMountChownWarnings(t *testing.T) {
	e, ch := newEnv(t)
	ch.on("lsblk", systest.Output(lsblkJSON))
	ch.on("chown", systest.Fail(1, "x"))
	ch.on("chmod", systest.Fail(1, "x"))
	e.fs.FailWrite["/var/lib/csd/mnt/ssd/.csd-target"] = errFake
	res, err := e.svc.mounts.Mount(context.Background(), "ssd", MountRequest{Kind: MountSSD, Source: "/dev/sda1"})
	if err != nil {
		t.Fatal(err)
	}
	w := strings.Join(res.Warnings, "|")
	if !strings.Contains(w, "chown") || !strings.Contains(w, "chmod") || !strings.Contains(w, "write marker") || !strings.Contains(w, "not mounted") {
		t.Fatal(w)
	}
}
