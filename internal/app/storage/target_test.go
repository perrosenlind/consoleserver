package storage

import (
	"errors"
	"strings"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestKindValid(t *testing.T) {
	for _, k := range []Kind{KindLocal, KindUSB, KindSSD, KindSMB, KindNFS} {
		if !k.Valid() {
			t.Errorf("%s should be valid", k)
		}
	}
	for _, k := range []Kind{"", "s3", "LOCAL"} {
		if k.Valid() {
			t.Errorf("%q should be invalid", k)
		}
	}
}

func TestTargetNeedsMount(t *testing.T) {
	if (Target{Kind: KindLocal}).NeedsMount() {
		t.Error("local must not need mount")
	}
	for _, k := range []Kind{KindUSB, KindSSD, KindSMB, KindNFS} {
		if !(Target{Kind: k}).NeedsMount() {
			t.Errorf("%s must need mount", k)
		}
	}
}

func TestTargetValidate(t *testing.T) {
	ok := func(mod func(*Target)) Target {
		tg := Target{ID: "sd", Kind: KindLocal, MountPoint: "/var/lib/csd"}
		mod(&tg)
		return tg
	}
	tests := []struct {
		name    string
		t       Target
		wantErr string
	}{
		{"local ok", ok(func(*Target) {}), ""},
		{"usb dev", ok(func(t *Target) { t.Kind, t.Source, t.MountPoint = KindUSB, "/dev/sda1", "/mnt/usb" }), ""},
		{"ssd uuid", ok(func(t *Target) { t.Kind, t.Source = KindSSD, "UUID=1234-abcd" }), ""},
		{"usb label", ok(func(t *Target) { t.Kind, t.Source = KindUSB, "LABEL=CSDDATA" }), ""},
		{"usb partuuid", ok(func(t *Target) { t.Kind, t.Source = KindUSB, "PARTUUID=0a1b-02" }), ""},
		{"smb ok", ok(func(t *Target) { t.Kind, t.Source, t.CredentialRef = KindSMB, "//192.0.2.20/share", "vault:smb1" }), ""},
		{"nfs ok", ok(func(t *Target) { t.Kind, t.Source = KindNFS, "198.51.100.5:/export/csd" }), ""},
		{"nfs v6", ok(func(t *Target) { t.Kind, t.Source = KindNFS, "[2001:db8::1]:/export" }), ""},
		{"options ok", ok(func(t *Target) { t.Options = []string{"noatime", "vers=4.1", "rw"} }), ""},
		{"bad id", ok(func(t *Target) { t.ID = "Bad ID" }), "target id"},
		{"empty id", ok(func(t *Target) { t.ID = "" }), "target id"},
		{"bad kind", ok(func(t *Target) { t.Kind = "s3" }), "unknown target kind"},
		{"relative mp", ok(func(t *Target) { t.MountPoint = "mnt/usb" }), "mount_point"},
		{"unclean mp", ok(func(t *Target) { t.MountPoint = "/mnt/../etc" }), "mount_point"},
		{"empty mp", ok(func(t *Target) { t.MountPoint = "" }), "mount_point"},
		{"root mp", ok(func(t *Target) { t.MountPoint = "/" }), "must not be /"},
		{"local with source", ok(func(t *Target) { t.Source = "/dev/sda1" }), "local target"},
		{"usb bad source", ok(func(t *Target) { t.Kind, t.Source = KindUSB, "sda1" }), "usb/ssd source"},
		{"usb injection", ok(func(t *Target) { t.Kind, t.Source = KindUSB, "/dev/sda1 /etc" }), "usb/ssd source"},
		{"smb bad", ok(func(t *Target) { t.Kind, t.Source = KindSMB, "192.0.2.20/share" }), "smb source"},
		{"nfs bad", ok(func(t *Target) { t.Kind, t.Source = KindNFS, "198.51.100.5/export" }), "nfs source"},
		{"cred on nfs", ok(func(t *Target) { t.Kind, t.Source, t.CredentialRef = KindNFS, "198.51.100.5:/x", "v" }), "credential_ref"},
		{"bad option", ok(func(t *Target) { t.Options = []string{"a,b"} }), "invalid mount option"},
		{"password option", ok(func(t *Target) { t.Options = []string{"password=hunter2"} }), "credential_ref"},
		{"user option", ok(func(t *Target) { t.Options = []string{"USERNAME=x"} }), "credential_ref"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.t.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want error containing %q", err, tc.wantErr)
			}
			var ce *contracts.Error
			if !errors.As(err, &ce) || ce.Code != contracts.ErrInvalid {
				t.Fatalf("want invalid_argument, got %v", err)
			}
			if strings.Contains(err.Error(), "hunter2") {
				t.Fatal("error leaks secret")
			}
		})
	}
}

func TestQuoteOpt(t *testing.T) {
	tests := []struct{ in, want string }{
		{"noatime", `"noatime"`},
		{"pass=secret,x", `"pass=…"`},
		{strings.Repeat("a", 50), `"` + strings.Repeat("a", 40) + `…"`},
	}
	for _, tc := range tests {
		if got := quoteOpt(tc.in); got != tc.want {
			t.Errorf("quoteOpt(%q)=%q want %q", tc.in, got, tc.want)
		}
	}
}
