package transfer

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jlaffaye/ftp"
	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/perrosenlind/consoleserver/internal/testutil"
)

func dialSSH(t *testing.T, addr, user, pass string) *ssh.Client {
	t.Helper()
	c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password(pass)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: testutil.Timeout(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestSFTPServerOperations(t *testing.T) {
	e := newEnv(t)
	st := e.start(ServerConfig{Name: "sftp", Protocol: SrvSFTP, Bind: []string{"127.0.0.1:0"}, Root: "misc", AllowUpload: true,
		Persistent: true, Users: []ServerUser{{Username: "alice", PasswordRef: "vault:alice"},
			{Username: "ro", PasswordRef: "vault:alice", ReadOnly: true}}})
	e.writeSrv("misc/a.txt", []byte("hello"))
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "s"), []byte("secret"), 0o600)
	os.Symlink(outside, e.srvFile("misc/esc"))

	sc, err := sftp.NewClient(dialSSH(t, st.Listening[0], "alice", "s3cret-pw"))
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	must := func(err error, what string) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}
	must(sc.Mkdir("/d"), "mkdir")
	must(sc.Rename("/a.txt", "/d/b.txt"), "rename")
	if err := sc.Rename("/nope", "/x"); err == nil {
		t.Error("rename missing")
	}
	e.writeSrv("misc/c.txt", []byte("c"))
	if err := sc.Rename("/c.txt", "/d/b.txt"); err == nil {
		t.Error("rename onto existing")
	}
	must(sc.PosixRename("/c.txt", "/d/b.txt"), "posix rename")
	ents, err := sc.ReadDir("/d")
	must(err, "readdir")
	if len(ents) != 1 || ents[0].Name() != "b.txt" {
		t.Errorf("readdir %v", ents)
	}
	fi, err := sc.Stat("/d/b.txt")
	must(err, "stat")
	if fi.Size() != 1 {
		t.Errorf("size %d", fi.Size())
	}
	if _, err := sc.Lstat("/d/b.txt"); err != nil {
		t.Errorf("lstat %v", err)
	}
	if _, err := sc.Stat("/nope"); err == nil {
		t.Error("stat missing")
	}
	if _, err := sc.ReadDir("/nope"); err == nil {
		t.Error("readdir missing")
	}
	if _, err := sc.ReadLink("/d/b.txt"); err == nil {
		t.Error("readlink should be unsupported")
	}
	if err := sc.Symlink("/d/b.txt", "/link"); err == nil {
		t.Error("symlink should be refused")
	}
	must(sc.Chmod("/d/b.txt", 0o600), "setstat ignored")
	if _, err := sc.Open("/esc/s"); err == nil {
		t.Error("symlink escape readable")
	}
	if _, err := sc.Open("/d"); err == nil {
		t.Error("opened directory as file")
	}
	if err := sc.Remove("/d"); err == nil {
		t.Error("remove dir via Remove")
	}
	if err := sc.RemoveDirectory("/d"); err == nil {
		t.Error("rmdir non-empty")
	}
	must(sc.Remove("/d/b.txt"), "remove")
	if err := sc.Remove("/d/none"); err == nil {
		t.Error("remove missing")
	}
	must(sc.RemoveDirectory("/d"), "rmdir")
	if err := sc.Remove("/"); err == nil {
		t.Error("remove root")
	}
	if err := sc.Rename("/esc", "/"); err == nil {
		t.Error("rename onto root")
	}
	// Random-offset writes.
	f, err := sc.Create("/w.bin")
	must(err, "create")
	f.WriteAt([]byte("world"), 6)
	f.WriteAt([]byte("hello "), 0)
	must(f.Close(), "close")
	if b, _ := os.ReadFile(e.srvFile("misc/w.bin")); string(b) != "hello world" {
		t.Errorf("writeat %q", b)
	}

	// Read-only user cannot mutate.
	ro, err := sftp.NewClient(dialSSH(t, st.Listening[0], "ro", "s3cret-pw"))
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if err := ro.Mkdir("/x"); err == nil {
		t.Error("ro mkdir")
	}
	if _, err := ro.Create("/x"); err == nil {
		t.Error("ro create")
	}
	if _, err := ro.Stat("/w.bin"); err != nil {
		t.Errorf("ro stat %v", err)
	}
}

func TestSSHServerRejectsOtherChannels(t *testing.T) {
	e := newEnv(t)
	st := e.start(ServerConfig{Name: "sftp", Protocol: SrvSFTP, Bind: []string{"127.0.0.1:0"}, Root: "misc", AllowUpload: true,
		Persistent: true, Users: []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}})
	c := dialSSH(t, st.Listening[0], "alice", "s3cret-pw")
	if _, err := c.Dial("tcp", "127.0.0.1:1"); err == nil {
		t.Error("port forwarding allowed")
	}
	s, _ := c.NewSession()
	if err := s.Shell(); err == nil {
		t.Error("shell allowed")
	}
	s.Close()
	s, _ = c.NewSession()
	s.Setenv("A", "b")
	if err := s.RequestSubsystem("netconf"); err == nil {
		t.Error("other subsystem allowed")
	}
	s.Close()
	s, _ = c.NewSession()
	if out, err := s.CombinedOutput("rm -rf /"); err == nil {
		t.Errorf("arbitrary exec allowed: %s", out)
	}
	s.Close()
}

// scpRaw runs a raw scp exec and returns stdin/stdout.
func scpRaw(t *testing.T, c *ssh.Client, cmd string) (*ssh.Session, io.WriteCloser, *bufio.Reader) {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := s.StdinPipe()
	out, _ := s.StdoutPipe()
	if err := s.Start(cmd); err != nil {
		t.Fatal(err)
	}
	return s, in, bufio.NewReader(out)
}

func TestSCPServerEdgeCases(t *testing.T) {
	e := newEnv(t)
	st := e.start(ServerConfig{Name: "sftp", Protocol: SrvSFTP, Bind: []string{"127.0.0.1:0"}, Root: "misc", AllowUpload: true,
		MaxFileSize: 100, Persistent: true, Users: []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}})
	c := dialSSH(t, st.Listening[0], "alice", "s3cret-pw")
	os.MkdirAll(e.srvFile("misc/dir"), 0o750)

	// Sink into a directory with a timestamp line and two files.
	s, in, out := scpRaw(t, c, "scp -t /dir")
	if scpAck(out) != nil {
		t.Fatal("initial ack")
	}
	in.Write([]byte("T1700000000 0 1700000000 0\n"))
	if scpAck(out) != nil {
		t.Fatal("T ack")
	}
	for _, f := range []struct{ name, data string }{{"one.txt", "111"}, {"two.txt", "2222"}} {
		in.Write([]byte("C0644 " + itoa(len(f.data)) + " " + f.name + "\n"))
		if err := scpAck(out); err != nil {
			t.Fatal(err)
		}
		in.Write([]byte(f.data))
		in.Write([]byte{0})
		if err := scpAck(out); err != nil {
			t.Fatal(err)
		}
	}
	in.Close()
	if err := s.Wait(); err != nil {
		t.Errorf("sink exit: %v", err)
	}
	if b, _ := os.ReadFile(e.srvFile("misc/dir/two.txt")); string(b) != "2222" {
		t.Errorf("two.txt %q", b)
	}

	for _, tc := range []struct {
		cmd    string
		header string
	}{
		{"scp -t /dir", "D0755 0 sub\n"},
		{"scp -t /dir", "C0644 101 big.bin\n"},
		{"scp -t /dir", "C0644 1 ../evil\n"},
		{"scp -t /dir", "Xjunk\n"},
		{"scp -t /nodir/x", "C0644 1 x\n"},
	} {
		s, in, out := scpRaw(t, c, tc.cmd)
		scpAck(out)
		in.Write([]byte(tc.header))
		if err := scpAck(out); err == nil {
			t.Errorf("%q accepted", tc.header)
		}
		in.Close()
		s.Wait()
	}
	// Source errors.
	for _, cmd := range []string{"scp -f /nope", "scp -f /dir", "scp -r -f /dir"} {
		s, in, out := scpRaw(t, c, cmd)
		in.Write([]byte{0})
		b, _ := out.ReadByte()
		if b == 'C' {
			t.Errorf("%s: sent a file", cmd)
		}
		in.Close()
		s.Wait()
	}
	// Sink without upload permission.
	e2 := newEnv(t)
	st2 := e2.start(ServerConfig{Name: "ro", Protocol: SrvSFTP, Bind: []string{"127.0.0.1:0"}, Persistent: true,
		Users: []ServerUser{{Username: "alice", PasswordRef: "vault:alice"}}})
	c2 := dialSSH(t, st2.Listening[0], "alice", "s3cret-pw")
	s, _, out = scpRaw(t, c2, "scp -t /misc/x")
	if err := scpAck(out); err == nil {
		t.Error("ro sink accepted")
	}
	s.Wait()
	if n := tempEntries(t, e.srvFile("misc/dir")); n != 0 {
		t.Errorf("temp files %d", n)
	}
}

func itoa(n int) string {
	var b bytes.Buffer
	if n == 0 {
		return "0"
	}
	var d []byte
	for n > 0 {
		d = append([]byte{byte('0' + n%10)}, d...)
		n /= 10
	}
	b.Write(d)
	return b.String()
}

func TestFTPLegacyListAndConnLimit(t *testing.T) {
	e := newEnv(t)
	st := e.start(ServerConfig{Name: "ftp", Protocol: SrvFTP, Bind: []string{"127.0.0.1:0"}, Root: "misc", Persistent: true,
		Anonymous: true, MaxConns: 1})
	e.writeSrv("misc/a.txt", []byte("hello"))
	os.MkdirAll(e.srvFile("misc/sub"), 0o750)
	c, err := ftp.Dial(st.Listening[0], ftp.DialWithDisabledMLSD(true), ftp.DialWithDisabledEPSV(true), ftp.DialWithTimeout(testutil.Timeout(t)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Quit()
	if err := c.Login("anonymous", "x"); err != nil {
		t.Fatal(err)
	}
	ents, err := c.List("-la")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, en := range ents {
		names = append(names, en.Name)
	}
	if strings.Join(names, ",") != "a.txt,sub" {
		t.Errorf("LIST %v", names)
	}
	if ents, err := c.List("a.txt"); err != nil || len(ents) != 1 || ents[0].Size != 5 {
		t.Errorf("LIST file %v %v", ents, err)
	}
	// Second connection exceeds MaxConns.
	conn, err := net.DialTimeout("tcp", st.Listening[0], testutil.Timeout(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(testutil.Timeout(t)))
	line, _ := bufio.NewReader(conn).ReadString('\n')
	if !strings.HasPrefix(line, "421") {
		t.Errorf("conn limit: %q", line)
	}
	if lsLine(mustStat(t, e.srvFile("misc/sub")))[0] != 'd' {
		t.Error("lsLine dir flag")
	}
}

func mustStat(t *testing.T, p string) os.FileInfo {
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}
