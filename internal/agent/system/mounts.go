package system

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/httpx"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/persist"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// Mount kinds (the non-local kinds of internal/app/storage).
const (
	MountSMB = "smb"
	MountNFS = "nfs"
	MountUSB = "usb"
	MountSSD = "ssd"
)

const (
	mountKind            = "mount"
	markerFile           = ".csd-target"
	DefaultMountTimeout  = 30 * time.Second
	MaxMountTimeout      = 2 * time.Minute
	maxMountOptions      = 16
	maxCredentialField   = 256
	lowSpacePercent      = 90.0
	mountStateMounted    = "mounted"
	mountStateUnmounted  = "unmounted"
	mountStateError      = "error"
	mountStateNeedsCreds = "needs_credentials"
	mountStateRestoring  = "restoring"
)

var (
	smbSourceRE = regexp.MustCompile(`^//[A-Za-z0-9.:\[\]-]+/[^\s/,\\][^\s,\\]*$`)
	nfsSourceRE = regexp.MustCompile(`^([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):/[^\s,\\]*$`)
	devSourceRE = regexp.MustCompile(`^(UUID=[A-Fa-f0-9-]{1,64}|LABEL=[A-Za-z0-9_.-]{1,64}|PARTUUID=[A-Fa-f0-9-]{1,64}|/dev/[A-Za-z0-9/_.-]{1,64})$`)
	ownerRE     = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}(:[a-z_][a-z0-9_-]{0,31})?$`)
	credRE      = regexp.MustCompile(`^[^\x00-\x1f\x7f]*$`)
)

// optRule validates the value of a key=value mount option ("" = flag).
type optRule func(v string) bool

func oneOf(vals ...string) optRule {
	return func(v string) bool { return slices.Contains(vals, v) }
}

func intRange(lo, hi int) optRule {
	return func(v string) bool {
		n, err := strconv.Atoi(v)
		return err == nil && n >= lo && n <= hi
	}
}

var flag optRule = func(v string) bool { return v == "" }

// Option allowlists per kind. nodev,nosuid,noexec are always enforced and
// may be given (no-op); ro is mapped to read_only. Everything else
// (credentials, uid/gid, exec, suid, dev, rw, ...) is refused.
var (
	commonOptions = map[string]optRule{"noatime": flag, "relatime": flag, "nodev": flag, "nosuid": flag, "noexec": flag, "ro": flag}
	kindOptions   = map[string]map[string]optRule{
		MountSMB: {"vers": oneOf("3", "3.0", "3.02", "3.1.1"), "sec": oneOf("ntlmssp", "ntlmsspi", "krb5", "krb5i"),
			"seal": flag, "noserverino": flag, "nobrl": flag, "cache": oneOf("strict", "none", "loose"),
			"actimeo": intRange(0, 3600), "echo_interval": intRange(1, 600)},
		MountNFS: {"vers": oneOf("3", "4", "4.0", "4.1", "4.2"), "sec": oneOf("sys", "krb5", "krb5i", "krb5p"),
			"timeo": intRange(1, 600), "retrans": intRange(0, 10), "nolock": flag, "proto": oneOf("tcp"), "port": intRange(1, 65535)},
		MountUSB: {"errors": oneOf("remount-ro")},
		MountSSD: {"errors": oneOf("remount-ro")},
	}
)

// Credentials are SMB credentials, passed per call and never persisted.
type Credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Domain   string `json:"domain,omitempty"`
}

// MountRequest is PUT /agent/v1/storage/mounts/{id}.
type MountRequest struct {
	Kind        string             `json:"kind"`
	Source      string             `json:"source"`
	Options     []string           `json:"options,omitempty"`
	Credentials *Credentials       `json:"credentials,omitempty"` // smb only; write-only
	ReadOnly    bool               `json:"read_only,omitempty"`
	Persist     bool               `json:"persist,omitempty"`
	MountPoint  string             `json:"mount_point,omitempty"` // optional; must be /var/lib/csd/mnt/<id>
	Timeout     contracts.Duration `json:"timeout,omitempty"`
}

// MountSpec is the stored (credential-free) form of a mount.
type MountSpec struct {
	ID             string             `json:"id"`
	Kind           string             `json:"kind"`
	Source         string             `json:"source"`
	Options        []string           `json:"options,omitempty"`
	ReadOnly       bool               `json:"read_only,omitempty"`
	Persist        bool               `json:"persist"`
	MountPoint     string             `json:"mount_point"`
	Timeout        contracts.Duration `json:"timeout,omitempty"`
	HasCredentials bool               `json:"has_credentials,omitempty"`
}

func (a MountSpec) same(b MountSpec) bool {
	return a.Kind == b.Kind && a.Source == b.Source && a.ReadOnly == b.ReadOnly && slices.Equal(a.Options, b.Options)
}

// MountStatus is the live state of a mount.
type MountStatus struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind,omitempty"`
	Source      string   `json:"source,omitempty"`
	MountPoint  string   `json:"mount_point"`
	State       string   `json:"state"` // mounted | unmounted | error | needs_credentials | restoring
	FSType      string   `json:"fs_type,omitempty"`
	Options     string   `json:"mount_options,omitempty"`
	TotalBytes  int64    `json:"total_bytes"`
	FreeBytes   int64    `json:"free_bytes"`
	UsedBytes   int64    `json:"used_bytes"`
	UsedPercent float64  `json:"used_percent"`
	Marker      string   `json:"marker,omitempty"` // ok | written | missing | mismatch
	Persist     bool     `json:"persist"`
	LastError   string   `json:"last_error,omitempty"`
	Hints       []string `json:"hints,omitempty"`
}

// MountResult is the desired-state response of PUT.
type MountResult struct {
	Applied  MountSpec   `json:"applied"`
	Changed  bool        `json:"changed"`
	Status   MountStatus `json:"status"`
	Warnings []string    `json:"warnings"`
}

// TrimResult is the result of fstrim.
type TrimResult struct {
	TrimmedBytes int64  `json:"trimmed_bytes"`
	Output       string `json:"output"`
}

type mountManager struct {
	s     *Service
	store *persist.Store

	mu      sync.Mutex // serializes mutations
	smu     sync.Mutex // guards state/lastErr
	state   map[string]string
	lastErr map[string]string
}

func (m *mountManager) setState(id, st, errMsg string) {
	m.smu.Lock()
	defer m.smu.Unlock()
	if st == "" {
		delete(m.state, id)
	} else {
		m.state[id] = st
	}
	if errMsg == "" {
		delete(m.lastErr, id)
	} else {
		m.lastErr[id] = errMsg
	}
}

func (m *mountManager) getState(id string) (string, string) {
	m.smu.Lock()
	defer m.smu.Unlock()
	return m.state[id], m.lastErr[id]
}

func (m *mountManager) mountPoint(id string) string { return path.Join(m.s.mntRoot(), id) }

// buildOptions validates user options and returns the final option list.
func (m *mountManager) buildOptions(kind string, user []string, readOnly bool, fsType string) ([]string, bool, error) {
	if len(user) > maxMountOptions {
		return nil, false, invalid("too many mount options")
	}
	allowed := kindOptions[kind]
	type kv struct{ k, v string }
	var given []kv
	for _, o := range user {
		k, v, _ := strings.Cut(o, "=")
		rule, ok := allowed[k]
		if !ok {
			rule, ok = commonOptions[k]
		}
		if !ok {
			return nil, false, invalid("mount option " + strconv.Quote(k) + " is not allowed for " + kind)
		}
		if !rule(v) {
			return nil, false, invalid("invalid value for mount option " + k)
		}
		if k == "ro" {
			readOnly = true
			continue
		}
		given = append(given, kv{k, v})
	}
	var out []string
	keys := map[string]bool{}
	add := func(k, v string) {
		if keys[k] {
			return
		}
		keys[k] = true
		if v == "" {
			out = append(out, k)
		} else {
			out = append(out, k+"="+v)
		}
	}
	for _, k := range []string{"nodev", "nosuid", "noexec"} {
		add(k, "")
	}
	if readOnly {
		add("ro", "")
	}
	for _, g := range given {
		add(g.k, g.v)
	}
	uid, gid := m.s.cfg.OwnerUID, m.s.cfg.OwnerGID
	switch kind {
	case MountSMB:
		add("vers", "3.0")
		if uid > 0 {
			add("uid", strconv.Itoa(uid))
			add("forceuid", "")
		}
		if gid > 0 {
			add("gid", strconv.Itoa(gid))
			add("forcegid", "")
		}
		add("file_mode", "0640")
		add("dir_mode", "0750")
	case MountNFS:
		add("soft", "")
		add("timeo", "50")
		add("retrans", "2")
	default:
		if !keys["relatime"] {
			add("noatime", "")
		}
		switch {
		case fsType == "ext4" || fsType == "ext3":
			add("commit", "60")
		case fsType == "vfat" || fsType == "exfat":
			if uid > 0 {
				add("uid", strconv.Itoa(uid))
			}
			if gid > 0 {
				add("gid", strconv.Itoa(gid))
			}
			add("fmask", "0137")
			add("dmask", "0027")
		}
	}
	return out, readOnly, nil
}

func validateCredentials(c *Credentials) error {
	for _, f := range []string{c.Username, c.Password, c.Domain} {
		if len(f) > maxCredentialField || !credRE.MatchString(f) {
			return invalid("credentials must not contain control characters and must be at most 256 bytes")
		}
	}
	if c.Username == "" {
		return invalid("credentials.username is required")
	}
	return nil
}

func (m *mountManager) validate(id string, req MountRequest) (time.Duration, error) {
	if !sys.ValidID(id) {
		return 0, invalid("invalid mount id")
	}
	if req.MountPoint != "" && req.MountPoint != m.mountPoint(id) {
		return 0, invalid("mount_point must be " + m.mountPoint(id))
	}
	switch req.Kind {
	case MountSMB:
		if !smbSourceRE.MatchString(req.Source) {
			return 0, invalid("smb source must look like //host/share")
		}
	case MountNFS:
		if !nfsSourceRE.MatchString(req.Source) {
			return 0, invalid("nfs source must look like host:/export")
		}
	case MountUSB, MountSSD:
		if !devSourceRE.MatchString(req.Source) {
			return 0, invalid("usb/ssd source must be UUID=, LABEL=, PARTUUID= or /dev/...")
		}
	default:
		return 0, invalid("kind must be smb, nfs, usb or ssd")
	}
	if req.Credentials != nil {
		if req.Kind != MountSMB {
			return 0, invalid("credentials are only supported for smb")
		}
		if err := validateCredentials(req.Credentials); err != nil {
			return 0, err
		}
	}
	t := time.Duration(req.Timeout)
	if t == 0 {
		t = DefaultMountTimeout
	}
	if t < time.Second || t > MaxMountTimeout {
		return 0, invalid("timeout must be between 1s and " + MaxMountTimeout.String())
	}
	return t, nil
}

// Devices lists block devices.
func (s *Service) Devices(ctx context.Context) ([]BlockDevice, error) {
	res, err := s.deps.Runner.Run(ctx, sys.Cmd{Name: "lsblk", Args: LsblkArgs})
	if err != nil {
		return nil, unavailable("lsblk: " + err.Error())
	}
	devs, err := ParseLsblk(res.Stdout, s.mntRoot())
	if err != nil {
		return nil, unavailable("lsblk: " + err.Error())
	}
	return devs, nil
}

// findDevice resolves a usb/ssd source and checks eligibility.
func (m *mountManager) findDevice(ctx context.Context, source, mp string) (BlockDevice, string, error) {
	devs, err := m.s.Devices(ctx)
	if err != nil {
		return BlockDevice{}, "", err
	}
	key, val, _ := strings.Cut(source, "=")
	for _, d := range devs {
		match := false
		switch key {
		case "UUID":
			match = strings.EqualFold(d.UUID, val)
		case "LABEL":
			match = d.Label == val
		case "PARTUUID":
			match = strings.EqualFold(d.PartUUID, val)
		default:
			match = d.Path == source
		}
		if !match {
			continue
		}
		if !d.Eligible {
			if strings.HasPrefix(d.Reason, "mounted outside") {
				return d, "", conflict("device " + d.Path + " is " + d.Reason)
			}
			return d, "", invalid("device " + d.Path + " cannot be used: " + d.Reason)
		}
		for _, mpt := range d.MountPoints {
			if mpt != mp {
				return d, "", conflict("device " + d.Path + " is already mounted at " + mpt)
			}
		}
		what := d.Path
		switch {
		case d.UUID != "":
			what = "/dev/disk/by-uuid/" + d.UUID
		case d.PartUUID != "":
			what = "/dev/disk/by-partuuid/" + d.PartUUID
		case d.Label != "":
			what = "/dev/disk/by-label/" + d.Label
		}
		return d, what, nil
	}
	return BlockDevice{}, "", notFound("no block device matches " + source)
}

type findmntFS struct {
	Target  string  `json:"target"`
	Source  string  `json:"source"`
	FSType  string  `json:"fstype"`
	Options string  `json:"options"`
	Size    flexInt `json:"size"`
	Avail   flexInt `json:"avail"`
	Used    flexInt `json:"used"`
}

// probe returns the live mount at mp (nil if nothing is mounted).
func (m *mountManager) probe(ctx context.Context, mp string) (*findmntFS, error) {
	res, err := m.s.deps.Runner.Run(ctx, sys.Cmd{Name: "findmnt", Args: []string{"-J", "-b", "-o", "TARGET,SOURCE,FSTYPE,OPTIONS,SIZE,AVAIL,USED", "--mountpoint", mp}})
	if err != nil {
		var ee *sys.ExitError
		if errors.As(err, &ee) && ee.ExitCode == 1 {
			return nil, nil
		}
		return nil, unavailable("findmnt: " + err.Error())
	}
	var doc struct {
		Filesystems []findmntFS `json:"filesystems"`
	}
	if err := json.Unmarshal(res.Stdout, &doc); err != nil {
		return nil, unavailable("findmnt: " + err.Error())
	}
	for _, f := range doc.Filesystems {
		if f.Target == mp {
			return &f, nil
		}
	}
	return nil, nil
}

func (m *mountManager) spec(id string) (MountSpec, bool) {
	sp, ok := m.store.Get(mountKind, id)
	if !ok {
		return MountSpec{}, false
	}
	var ms MountSpec
	if err := json.Unmarshal(sp.Config, &ms); err != nil {
		return MountSpec{}, false
	}
	return ms, true
}

// Status returns the live state of mount id.
func (m *mountManager) Status(ctx context.Context, id string) (MountStatus, error) {
	if !sys.ValidID(id) {
		return MountStatus{}, invalid("invalid mount id")
	}
	mp := m.mountPoint(id)
	ms, known := m.spec(id)
	st := MountStatus{ID: id, MountPoint: mp, State: mountStateUnmounted, Kind: ms.Kind, Source: ms.Source, Persist: ms.Persist}
	f, err := m.probe(ctx, mp)
	state, lastErr := m.getState(id)
	st.LastError = lastErr
	if err != nil {
		st.State, st.LastError = mountStateError, err.Error()
		return st, nil
	}
	if f == nil {
		if !known && state == "" {
			return st, notFound("mount " + id + " not found")
		}
		if state != "" {
			st.State = state
		}
		return st, nil
	}
	st.State, st.FSType, st.Options = mountStateMounted, f.FSType, f.Options
	st.TotalBytes, st.FreeBytes, st.UsedBytes = int64(f.Size), int64(f.Avail), int64(f.Used)
	if st.TotalBytes > 0 {
		st.UsedPercent = float64(int64(1000*float64(st.UsedBytes)/float64(st.TotalBytes))) / 10
	}
	if st.UsedPercent >= lowSpacePercent {
		st.Hints = append(st.Hints, "low free space")
	}
	if b, err := m.s.deps.FS.ReadFile(path.Join(mp, markerFile)); err != nil {
		st.Marker = "missing"
	} else if strings.TrimSpace(string(b)) == id {
		st.Marker = "ok"
	} else {
		st.Marker = "mismatch"
	}
	return st, nil
}

// Mount converges mount id to req.
func (m *mountManager) Mount(ctx context.Context, id string, req MountRequest) (MountResult, error) {
	timeout, err := m.validate(id, req)
	if err != nil {
		return MountResult{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.mountLocked(ctx, id, req, timeout)
}

func (m *mountManager) mountLocked(ctx context.Context, id string, req MountRequest, timeout time.Duration) (MountResult, error) {
	s := m.s
	mp := m.mountPoint(id)
	res := MountResult{Warnings: []string{}}
	fsType, what := "", req.Source
	var dev BlockDevice
	switch req.Kind {
	case MountSMB:
		fsType = "cifs"
	case MountNFS:
		fsType = "nfs4"
		for _, o := range req.Options {
			if o == "vers=3" {
				fsType = "nfs"
			}
		}
	default:
		var err error
		dev, what, err = m.findDevice(ctx, req.Source, mp)
		if err != nil {
			return res, err
		}
		fsType = dev.FSType
		if dev.ReadOnly && !req.ReadOnly {
			req.ReadOnly = true
			res.Warnings = append(res.Warnings, "device is read-only: mounted read-only")
		}
	}
	opts, ro, err := m.buildOptions(req.Kind, req.Options, req.ReadOnly, fsType)
	if err != nil {
		return res, err
	}
	spec := MountSpec{ID: id, Kind: req.Kind, Source: req.Source, Options: slices.Clone(req.Options), ReadOnly: ro, Persist: req.Persist,
		MountPoint: mp, Timeout: contracts.Duration(timeout), HasCredentials: req.Credentials != nil}
	res.Applied = spec
	cur, err := m.probe(ctx, mp)
	if err != nil {
		return res, err
	}
	if cur != nil {
		old, ok := m.spec(id)
		if !ok || !old.same(spec) {
			return res, conflict("something is already mounted at " + mp + " with different settings: unmount first")
		}
		if err := m.store.Put(mountKind, id, spec.Persist, spec); err != nil {
			return res, err
		}
		m.setState(id, "", "")
		res.Status, _ = m.Status(ctx, id)
		return res, nil
	}
	if req.Kind == MountSMB && req.Credentials == nil {
		opts = append(opts, "guest")
	}
	if err := s.deps.FS.MkdirAll(mp, 0o750); err != nil {
		return res, err
	}
	credPath := ""
	if req.Credentials != nil {
		credPath = path.Join(s.cfg.CredDir, id+".cred")
		c := req.Credentials
		body := "username=" + c.Username + "\npassword=" + c.Password + "\n"
		if c.Domain != "" {
			body += "domain=" + c.Domain + "\n"
		}
		if err := s.deps.FS.WriteFile(credPath, []byte(body), 0o600); err != nil {
			return res, err
		}
		defer func() { _ = s.deps.FS.Remove(credPath) }()
		opts = append(opts, "credentials="+credPath)
	}
	args := []string{"--no-ask-password", "--fsck=no", "--collect", "--description=csd storage " + id,
		"-t", fsType, "-o", strings.Join(opts, ","), "--property=TimeoutSec=" + strconv.Itoa(int(timeout/time.Second)), what, mp}
	mctx, cancel := context.WithTimeout(ctx, timeout+10*time.Second)
	_, err = s.deps.Runner.Run(mctx, sys.Cmd{Name: "systemd-mount", Args: args})
	cancel()
	if err != nil {
		msg := "mount failed: " + err.Error()
		if credPath != "" {
			msg = strings.ReplaceAll(msg, req.Credentials.Password, "***")
		}
		m.setState(id, mountStateError, msg)
		return res, unavailable(msg)
	}
	if err := m.store.Put(mountKind, id, spec.Persist, spec); err != nil {
		return res, err
	}
	m.setState(id, "", "")
	res.Changed = true
	if !ro {
		res.Warnings = append(res.Warnings, m.prepareRoot(ctx, id, mp, fsType)...)
	}
	res.Status, _ = m.Status(ctx, id)
	if res.Status.Marker == "mismatch" {
		res.Warnings = append(res.Warnings, "marker "+markerFile+" belongs to a different target")
	}
	if res.Status.State != mountStateMounted {
		res.Warnings = append(res.Warnings, "mount reported success but the mount point is not mounted")
	}
	return res, nil
}

// prepareRoot sets ownership on POSIX filesystems and writes the marker.
func (m *mountManager) prepareRoot(ctx context.Context, id, mp, fsType string) []string {
	var warn []string
	s := m.s
	if s.cfg.Owner != "" && slices.Contains(posixFS, fsType) {
		if _, err := s.deps.Runner.Run(ctx, sys.Cmd{Name: "chown", Args: []string{s.cfg.Owner, mp}}); err != nil {
			warn = append(warn, "chown: "+err.Error())
		}
		if _, err := s.deps.Runner.Run(ctx, sys.Cmd{Name: "chmod", Args: []string{"0750", mp}}); err != nil {
			warn = append(warn, "chmod: "+err.Error())
		}
	}
	mk := path.Join(mp, markerFile)
	if _, err := s.deps.FS.ReadFile(mk); sys.IsNotExist(err) {
		if err := s.deps.FS.WriteFile(mk, []byte(id+"\n"), 0o644); err != nil {
			warn = append(warn, "write marker: "+err.Error())
		}
	}
	return warn
}

// Unmount unmounts id and forgets its spec. force uses a lazy unmount.
func (m *mountManager) Unmount(ctx context.Context, id string, force bool) error {
	if !sys.ValidID(id) {
		return invalid("invalid mount id")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.unmountLocked(ctx, id, force); err != nil {
		return err
	}
	m.setState(id, "", "")
	return m.store.Delete(mountKind, id)
}

func (m *mountManager) unmountLocked(ctx context.Context, id string, force bool) error {
	mp := m.mountPoint(id)
	cur, err := m.probe(ctx, mp)
	if err != nil {
		return err
	}
	if cur == nil {
		return nil
	}
	cmd := sys.Cmd{Name: "systemd-umount", Args: []string{"--no-ask-password", mp}}
	if force {
		cmd = hostCmd("csd-umount-"+id+".service", nil, "umount", "-l", mp)
	}
	uctx, cancel := context.WithTimeout(ctx, MaxMountTimeout)
	defer cancel()
	if _, err := m.s.deps.Runner.Run(uctx, cmd); err != nil {
		if !force && strings.Contains(err.Error(), "busy") {
			return conflict("mount point is busy: close writers first or use force")
		}
		return unavailable("unmount " + mp + ": " + err.Error())
	}
	return nil
}

// List returns the status of every known mount.
func (m *mountManager) List(ctx context.Context) []MountStatus {
	out := []MountStatus{}
	for _, sp := range m.store.List(mountKind) {
		st, err := m.Status(ctx, sp.ID)
		if err != nil {
			continue
		}
		out = append(out, st)
	}
	return out
}

// Trim runs fstrim on a mounted usb/ssd target.
func (m *mountManager) Trim(ctx context.Context, id string) (TrimResult, error) {
	st, err := m.Status(ctx, id)
	if err != nil {
		return TrimResult{}, err
	}
	if st.State != mountStateMounted {
		return TrimResult{}, conflict("mount " + id + " is not mounted")
	}
	if st.Kind != MountUSB && st.Kind != MountSSD {
		return TrimResult{}, invalid("fstrim is only supported for usb/ssd targets")
	}
	tctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	res, err := m.s.deps.Runner.Run(tctx, sys.Cmd{Name: "fstrim", Args: []string{"-v", st.MountPoint}})
	if err != nil {
		return TrimResult{}, unavailable("fstrim: " + err.Error())
	}
	return ParseFstrim(res.Stdout), nil
}

var fstrimRE = regexp.MustCompile(`\((\d+) bytes\) trimmed`)

// ParseFstrim parses `fstrim -v` output ("/mnt: 1 GiB (1073741824 bytes) trimmed").
func ParseFstrim(out []byte) TrimResult {
	r := TrimResult{Output: strings.TrimSpace(string(out))}
	if m := fstrimRE.FindSubmatch(out); m != nil {
		r.TrimmedBytes, _ = strconv.ParseInt(string(m[1]), 10, 64)
	}
	return r
}

// Restore implements persist.Restorer: persistent mounts are re-mounted at
// agent start. SMB mounts with credentials wait for the app to PUT them again
// (credentials are never stored): state needs_credentials.
func (m *mountManager) Restore(ctx context.Context, sp persist.Spec) error {
	var ms MountSpec
	if err := json.Unmarshal(sp.Config, &ms); err != nil {
		return err
	}
	if ms.HasCredentials {
		m.setState(ms.ID, mountStateNeedsCreds, "")
		return nil
	}
	timeout, err := m.validate(ms.ID, MountRequest{Kind: ms.Kind, Source: ms.Source, Options: ms.Options, ReadOnly: ms.ReadOnly, Timeout: ms.Timeout})
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, err = m.mountLocked(ctx, ms.ID, MountRequest{Kind: ms.Kind, Source: ms.Source, Options: ms.Options, ReadOnly: ms.ReadOnly, Persist: true, Timeout: ms.Timeout}, timeout)
	return err
}

// Cleanup unmounts a temporary mount left from before the agent restart.
func (m *mountManager) Cleanup(ctx context.Context, sp persist.Spec) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.unmountLocked(ctx, sp.ID, false)
}

func (s *Service) registerStorage(mux *http.ServeMux, az httpx.Authorizer) {
	m := s.mounts
	mux.HandleFunc("GET /agent/v1/storage/devices", httpx.Guard(az, ActionStorageRead, func(w http.ResponseWriter, r *http.Request) {
		devs, err := s.Devices(r.Context())
		httpx.Reply(w, map[string]any{"items": devs}, err)
	}))
	mux.HandleFunc("GET /agent/v1/storage/mounts", httpx.Guard(az, ActionStorageRead, func(w http.ResponseWriter, r *http.Request) {
		httpx.Reply(w, map[string]any{"items": m.List(r.Context())}, nil)
	}))
	mux.HandleFunc("GET /agent/v1/storage/mounts/{id}", httpx.Guard(az, ActionStorageRead, func(w http.ResponseWriter, r *http.Request) {
		st, err := m.Status(r.Context(), r.PathValue("id"))
		httpx.Reply(w, st, err)
	}))
	mux.HandleFunc("PUT /agent/v1/storage/mounts/{id}", httpx.Guard(az, ActionStorageWrite, func(w http.ResponseWriter, r *http.Request) {
		var req MountRequest
		if err := httpx.Decode(r, &req); err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := m.Mount(r.Context(), r.PathValue("id"), req)
		httpx.Reply(w, res, err)
	}))
	mux.HandleFunc("DELETE /agent/v1/storage/mounts/{id}", httpx.Guard(az, ActionStorageWrite, func(w http.ResponseWriter, r *http.Request) {
		f := r.URL.Query().Get("force")
		err := m.Unmount(r.Context(), r.PathValue("id"), f == "1" || f == "true")
		httpx.Reply(w, nil, err)
	}))
	mux.HandleFunc("POST /agent/v1/storage/mounts/{id}/trim", httpx.Guard(az, ActionStorageWrite, func(w http.ResponseWriter, r *http.Request) {
		res, err := m.Trim(r.Context(), r.PathValue("id"))
		httpx.Reply(w, res, err)
	}))
}
