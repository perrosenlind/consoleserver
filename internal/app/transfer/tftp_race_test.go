package transfer

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/testutil"
)

// TestTFTPAbortOnWriteErr: a failed write must release the quota and the
// temp file before Write returns, i.e. before pin/tftp sends the ERROR
// packet; otherwise a client that retries at once is refused for quota
// still held by the rejected attempt (seen as a load-dependent failure of
// TestUploadPolicyAndQuota/tftp "small upload: upload quota exceeded").
func TestTFTPAbortOnWriteErr(t *testing.T) {
	e := newEnv(t)
	e.start(ServerConfig{Name: "rw", Protocol: SrvTFTP, Bind: []string{"127.0.0.1:0"}, Root: "misc",
		Persistent: true, AllowUpload: true, UploadQuota: 1000, MaxFileSize: 800})
	b := e.sm.svcs["rw"].(*base)
	up, err := b.root.create("big.bin", b.cfg.MaxFileSize, b.quota)
	if err != nil {
		t.Fatal(err)
	}
	w := abortOnWriteErr{up}
	if _, err := w.Write(make([]byte, 512)); err != nil {
		t.Fatal(err)
	}
	if b.quota.Used() != 512 {
		t.Fatalf("reserved %d, want 512", b.quota.Used())
	}
	if _, err := w.Write(make([]byte, 388)); err == nil {
		t.Fatal("write past max size succeeded")
	}
	if used := b.quota.Used(); used != 0 {
		t.Errorf("quota still holds %d bytes after the failed write", used)
	}
	if n := countTemp(e.srvFile("misc")); n != 0 {
		t.Errorf("%d temp files left after the failed write", n)
	}
	up.Abort() // the handler aborts again: must be harmless
	if used := b.quota.Used(); used != 0 {
		t.Errorf("double abort refunded twice: used %d", used)
	}
}

// tftpRQ builds a raw TFTP request (op 1 = RRQ, 2 = WRQ) for name, octet mode.
func tftpRQ(op byte, name string) []byte {
	b := []byte{0, op}
	b = append(b, name...)
	b = append(b, 0)
	b = append(b, "octet"...)
	return append(b, 0)
}

// TestTFTPRejectedRequestFlood is the regression test for a crash in
// pin/tftp's single-port mode (patched in third_party/pin-tftp): when a
// transfer ended, the library closed the per-transfer channel while its
// dispatcher could still be sending a packet from the same client to it
// (race detector: closechan vs chansend; in production a "send on closed
// channel" panic that kills csd-app). Many clients send a request that is
// rejected at once (WRQ to a read-only service: receiver abort path; RRQ
// for a missing file: sender abort path) and keep retransmitting it while
// the server ends the transfer.
//
// The service must survive and keep answering every request with an error.
func TestTFTPRejectedRequestFlood(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   byte
	}{{"wrq-readonly", 2}, {"rrq-missing", 1}} {
		t.Run(tc.name, func(t *testing.T) { tftpRejectFlood(t, tc.op) })
	}
}

func tftpRejectFlood(t *testing.T, op byte) {
	e := newEnv(t)
	st := e.start(ServerConfig{Name: "ro", Protocol: SrvTFTP, Bind: []string{"127.0.0.1:0"}, Root: "misc", Persistent: true})
	srv, err := net.ResolveUDPAddr("udp", st.Listening[0])
	if err != nil {
		t.Fatal(err)
	}
	// expectError waits for the server's ERROR packet (opcode 5) on conn.
	expectError := func(conn *net.UDPConn) error {
		_ = conn.SetReadDeadline(time.Now().Add(testutil.Timeout(t)))
		buf := make([]byte, 600)
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		if n < 4 || buf[1] != 5 {
			t.Errorf("expected ERROR, got % x", buf[:n])
		}
		return nil
	}
	const (
		clients = 16
		rounds  = 20
		burst   = 8
	)
	var wg sync.WaitGroup
	errs := make(chan error, clients)
	for c := 0; c < clients; c++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := 0; r < rounds; r++ {
				// A fresh source port per round is a fresh transfer.
				conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
				if err != nil {
					errs <- err
					return
				}
				req := tftpRQ(op, "none.bin")
				for i := 0; i < burst; i++ {
					if _, err := conn.WriteToUDP(req, srv); err != nil {
						conn.Close()
						errs <- err
						return
					}
				}
				err = expectError(conn)
				conn.Close()
				if err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("client: %v", err)
	}
	// The service is still alive and still rejects the request.
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.WriteToUDP(tftpRQ(op, "x.bin"), srv); err != nil {
		t.Fatal(err)
	}
	if err := expectError(conn); err != nil {
		t.Fatalf("service no longer answers: %v", err)
	}
	if got, _ := e.sm.Get("ro"); got.State != StateRunning {
		t.Fatalf("service state %s", got.State)
	}
}
