package mountclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/perrosenlind/consoleserver/internal/agent/system"
	"github.com/perrosenlind/consoleserver/internal/app/storage"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type fakeAgent struct {
	mu      sync.Mutex
	last    system.MountRequest
	method  string
	path    string
	state   string
	errCode int
}

func (f *fakeAgent) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.method, f.path = r.Method, r.URL.Path
	if f.errCode != 0 {
		w.WriteHeader(f.errCode)
		if f.errCode != 502 {
			_ = json.NewEncoder(w).Encode(map[string]any{"error": contracts.Errf(contracts.ErrNotFound, "nope")})
		}
		return
	}
	switch r.Method {
	case http.MethodPut:
		_ = json.NewDecoder(r.Body).Decode(&f.last)
		_ = json.NewEncoder(w).Encode(system.MountResult{Status: system.MountStatus{State: f.state}})
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(system.MountStatus{State: f.state})
	case http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
	}
}

func newClient(t *testing.T) (*Client, *fakeAgent) {
	fa := &fakeAgent{state: "mounted"}
	srv := httptest.NewServer(fa)
	t.Cleanup(srv.Close)
	return &Client{BaseURL: srv.URL + "/", HTTP: srv.Client(), Persist: true,
		Credentials: func(_ context.Context, ref string) (system.Credentials, error) {
			if ref == "bad" {
				return system.Credentials{}, errors.New("vault sealed")
			}
			return system.Credentials{Username: "csd", Password: "pw-" + ref}, nil
		}}, fa
}

func TestMount(t *testing.T) {
	c, fa := newClient(t)
	ctx := context.Background()
	tgt := storage.Target{ID: "nas", Kind: storage.KindSMB, MountPoint: "/var/lib/csd/mnt/nas", Source: "//198.51.100.30/csd",
		Options: []string{"noatime"}, CredentialRef: "v1", ReadOnly: true}
	if err := c.Mount(ctx, tgt); err != nil {
		t.Fatal(err)
	}
	if fa.method != "PUT" || fa.path != "/agent/v1/storage/mounts/nas" || fa.last.Kind != "smb" || fa.last.Credentials == nil ||
		fa.last.Credentials.Password != "pw-v1" || !fa.last.Persist || !fa.last.ReadOnly || fa.last.Options[0] != "noatime" ||
		fa.last.MountPoint != "/var/lib/csd/mnt/nas" {
		t.Fatalf("%+v", fa.last)
	}
	fa.state = "error"
	if err := c.Mount(ctx, tgt); err == nil {
		t.Fatal("state error")
	}
	tgt.CredentialRef = "bad"
	if err := c.Mount(ctx, tgt); err == nil || !strings.Contains(err.Error(), "sealed") {
		t.Fatal(err)
	}
	c.Credentials = nil
	if err := c.Mount(ctx, tgt); err == nil {
		t.Fatal("no resolver")
	}
	for _, bad := range []storage.Target{
		{ID: "l", Kind: storage.KindLocal, MountPoint: "/var/lib/csd/data"},
		{ID: "usb", Kind: storage.KindUSB, MountPoint: "/mnt/usb"},
		{ID: "usb", Kind: storage.KindUSB, MountPoint: "/var/lib/csd/mnt/other"},
		{ID: "x", Kind: storage.KindUSB, MountPoint: "/var/lib/csd/mnt/a/b"},
		{ID: "x", Kind: storage.KindUSB, MountPoint: "/var/lib/csd/mnt/bad id"},
	} {
		if err := c.Mount(ctx, bad); err == nil {
			t.Errorf("%+v: want error", bad)
		}
	}
}

func TestUnmountAndIsMounted(t *testing.T) {
	c, fa := newClient(t)
	ctx := context.Background()
	if err := c.Unmount(ctx, "/var/lib/csd/mnt/usb"); err != nil || fa.method != "DELETE" {
		t.Fatal(err, fa.method)
	}
	if ok, err := c.IsMounted(ctx, "/var/lib/csd/mnt/usb"); !ok || err != nil {
		t.Fatal(ok, err)
	}
	fa.state = "unmounted"
	if ok, _ := c.IsMounted(ctx, "/var/lib/csd/mnt/usb"); ok {
		t.Fatal("unmounted")
	}
	fa.errCode = 404
	if ok, err := c.IsMounted(ctx, "/var/lib/csd/mnt/usb"); ok || err != nil {
		t.Fatal("404 means not mounted", err)
	}
	if err := c.Unmount(ctx, "/var/lib/csd/mnt/usb"); err == nil {
		t.Fatal("error envelope")
	}
	fa.errCode = 502
	if _, err := c.IsMounted(ctx, "/var/lib/csd/mnt/usb"); err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatal(err)
	}
	if err := c.Unmount(ctx, "/mnt/usb"); err == nil {
		t.Fatal("bad mount point")
	}
	if _, err := c.IsMounted(ctx, "relative"); err == nil {
		t.Fatal("bad mount point")
	}
	// transport errors and bad URLs
	c.BaseURL = "http://127.0.0.1:1"
	if err := c.Unmount(ctx, "/var/lib/csd/mnt/usb"); err == nil {
		t.Fatal("transport")
	}
	c.BaseURL = "http://[::1"
	if err := c.Unmount(ctx, "/var/lib/csd/mnt/usb"); err == nil {
		t.Fatal("bad url")
	}
}

func TestDoBadBodies(t *testing.T) {
	c, _ := newClient(t)
	if err := c.do(context.Background(), "PUT", "/x", make(chan int), nil); err == nil {
		t.Fatal("marshal error")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{")) }))
	defer srv.Close()
	c.BaseURL = srv.URL
	var v map[string]any
	if err := c.do(context.Background(), "GET", "/x", nil, &v); err == nil {
		t.Fatal("decode error")
	}
}
