package transfer

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUploadCommitAbortAndTransferError(t *testing.T) {
	dir := t.TempDir()
	r, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c := &chroot{r: r}
	q := NewQuota(100)
	b := &base{cfg: ServerConfig{Name: "svc"}}
	if b.Name() != "svc" {
		t.Error("Name")
	}

	// TransferError marks the upload failed: Close aborts and releases quota.
	up, err := c.create("a.bin", 0, q)
	if err != nil {
		t.Fatal(err)
	}
	su := &sftpUpload{upload: up, b: b}
	if _, err := su.WriteAt([]byte("hello"), 0); err != nil {
		t.Fatal(err)
	}
	if q.Used() != 5 {
		t.Errorf("used %d", q.Used())
	}
	su.TransferError(io.ErrUnexpectedEOF)
	if err := su.Close(); err == nil {
		t.Error("failed upload closed without error")
	}
	if q.Used() != 0 {
		t.Errorf("quota not released: %d", q.Used())
	}
	if _, err := os.Stat(filepath.Join(dir, "a.bin")); !os.IsNotExist(err) {
		t.Error("aborted upload stored")
	}
	if countTemp(dir) != 0 {
		t.Error("temp left")
	}
	// WriteAt beyond max size.
	up, _ = c.create("b.bin", 4, q)
	if _, err := up.WriteAt([]byte("12345"), 0); err == nil {
		t.Error("max size not enforced in WriteAt")
	}
	up.Abort()
	up.Abort() // idempotent
	// Commit fails when the target directory vanished; temp is cleaned.
	os.Mkdir(filepath.Join(dir, "sub"), 0o750)
	up, _ = c.create("sub/c.bin", 0, nil)
	up.Write([]byte("x"))
	os.Rename(filepath.Join(dir, "sub"), filepath.Join(dir, "gone"))
	if err := up.Commit(); err == nil {
		t.Error("commit into vanished dir succeeded")
	}
	if err := up.Commit(); err != nil {
		t.Error("second commit should be a no-op")
	}
	// Creating over a directory or symlink, or the root, is refused.
	if _, err := c.create("gone", 0, nil); err == nil {
		t.Error("create over directory")
	}
	if _, err := c.create(".", 0, nil); err == nil {
		t.Error("create root")
	}
	os.Symlink("gone", filepath.Join(dir, "ln"))
	if _, err := c.create("ln", 0, nil); err == nil {
		t.Error("create over symlink")
	}
}

func TestSCPClientErrors(t *testing.T) {
	e := newEnv(t)
	st := e.start(ServerConfig{Name: "sftp", Protocol: SrvSFTP, Bind: []string{"127.0.0.1:0"}, Persistent: true,
		Users: []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}})
	h, p := hostPort(t, st.Listening[0])
	base := Request{Protocol: ProtoSCP, Host: h, Port: p, CredentialRef: "vault:alice", InsecureIgnoreHostKey: true}
	get := base
	get.Direction, get.RemotePath, get.LocalPath = Get, "/misc", "misc/x"
	if _, err := e.client.Run(e.ctx, get, nil); err == nil || !strings.Contains(err.Error(), "scp") {
		t.Errorf("scp get of directory: %v", err)
	}
	e.writeLocal("misc/up.bin", []byte("data"))
	put := base
	put.Direction, put.RemotePath, put.LocalPath = Put, "/misc/up.bin", "misc/up.bin"
	if _, err := e.client.Run(e.ctx, put, nil); err == nil {
		t.Error("scp put to read-only service succeeded")
	}
}
