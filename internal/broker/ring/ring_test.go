package ring

import (
	"bytes"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

func rx(s string) contracts.Frame { return contracts.Frame{Dir: contracts.DirRX, Data: []byte(s)} }

func recv(t *testing.T, s *Sub) contracts.Frame {
	t.Helper()
	select {
	case f, ok := <-s.Frames():
		if !ok {
			t.Fatal("channel closed")
		}
		return f
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("timeout waiting for frame")
	}
	return contracts.Frame{}
}

func TestAppendSeqAndCopy(t *testing.T) {
	r := New(4096)
	buf := []byte("abc")
	seq, err := r.Append(contracts.Frame{Dir: contracts.DirRX, Data: buf})
	if err != nil || seq != 1 {
		t.Fatalf("seq=%d err=%v", seq, err)
	}
	buf[0] = 'X' // caller reuses buffer
	fr, next, lost := r.Read(0, 0)
	if len(fr) != 1 || string(fr[0].Data) != "abc" || next != 1 || lost != 0 {
		t.Fatalf("read %v next=%d lost=%d", fr, next, lost)
	}
	if fr[0].TS == 0 {
		t.Fatal("ts not set")
	}
}

func TestBudgetEvictionAndSplit(t *testing.T) {
	r := New(1024)
	for i := 0; i < 100; i++ {
		r.Append(rx("0123456789"))
	}
	if r.Bytes() > 1024 {
		t.Fatalf("over budget: %d", r.Bytes())
	}
	if r.HeadSeq() != 100 || r.TailSeq() <= 1 {
		t.Fatalf("head=%d tail=%d", r.HeadSeq(), r.TailSeq())
	}
	_, _, lost := r.Read(0, 0)
	if lost == 0 {
		t.Fatal("expected lost frames from evicted range")
	}
	// Oversize frame is split into parts no larger than budget/4.
	big := bytes.Repeat([]byte{'z'}, 3000)
	r2 := New(1024)
	last, _ := r2.Append(contracts.Frame{Dir: contracts.DirRX, Data: big})
	if last < 2 {
		t.Fatalf("expected split, last=%d", last)
	}
	if r2.Bytes() > 1024 {
		t.Fatalf("over budget %d", r2.Bytes())
	}
}

func TestAttachReplayAndLive(t *testing.T) {
	r := New(0)
	for i := 1; i <= 5; i++ {
		r.Append(rx(fmt.Sprint(i)))
	}
	s, err := r.Attach(2, 0) // frames after seq 2
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for want := uint64(3); want <= 5; want++ {
		if f := recv(t, s); f.Seq != want {
			t.Fatalf("got seq %d want %d", f.Seq, want)
		}
	}
	r.Append(rx("6"))
	if f := recv(t, s); f.Seq != 6 || string(f.Data) != "6" {
		t.Fatalf("live frame %+v", f)
	}
	live, _ := r.Attach(0, 0)
	defer live.Close()
	r.Append(rx("7"))
	if f := recv(t, live); f.Seq != 7 {
		t.Fatalf("live tail got %d", f.Seq)
	}
}

func TestAttachFromEvictedGetsGap(t *testing.T) {
	r := New(1024)
	for i := 0; i < 100; i++ {
		r.Append(rx("0123456789"))
	}
	tail := r.TailSeq()
	s, _ := r.Attach(1, 0)
	defer s.Close()
	f := recv(t, s)
	if f.Dir != contracts.DirEvent || f.Event.Type != contracts.EvGap || f.Seq != tail-1 || f.Event.Data["from_seq"] != uint64(2) || f.Event.Data["to_seq"] != tail-1 {
		t.Fatalf("want gap, got %+v", f)
	}
	if f.Event.Count != tail-2 {
		t.Fatalf("gap count %d want %d", f.Event.Count, tail-2)
	}
	if g := recv(t, s); g.Seq != tail {
		t.Fatalf("after gap got seq %d want %d", g.Seq, tail)
	}
}

// A subscriber that never reads must not block the producer; once it resumes
// reading it receives a gap and then contiguous frames from the tail.
func TestSlowConsumerNeverBlocksProducer(t *testing.T) {
	r := New(8 << 10)
	slow, _ := r.Attach(0, 4)
	defer slow.Close()
	fast, _ := r.Attach(0, 4096)
	defer fast.Close()

	done := make(chan struct{})
	go func() {
		for i := 0; i < 20000; i++ {
			r.Append(rx("payload-payload-payload"))
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("producer blocked by slow consumer")
	}
	// Fast consumer sees contiguous seqs or gaps, never duplicates.
	var last uint64
	sawGap := false
	timeout := time.After(testutil.Timeout(t))
	for last < 20000 {
		select {
		case f := <-fast.Frames():
			if f.Seq == 0 {
				sawGap = true
				continue
			}
			if f.Seq <= last {
				t.Fatalf("non-monotonic %d after %d", f.Seq, last)
			}
			last = f.Seq
		case <-timeout:
			t.Fatalf("fast consumer stuck at %d", last)
		}
	}
	_ = sawGap
	// Slow consumer: drain what it buffered, then must see a gap.
	got := false
	for i := 0; i < 4+batchSize+1 && !got; i++ {
		f := recv(t, slow)
		if f.Dir == contracts.DirEvent && f.Event.Type == contracts.EvGap {
			got = true
		}
	}
	if !got {
		t.Fatal("slow consumer never got a gap")
	}
	if slow.Lost() == 0 {
		t.Fatal("lost not counted")
	}
	// And is resynced: next frames are contiguous from the tail.
	a := recv(t, slow)
	b := recv(t, slow)
	if b.Seq != a.Seq+1 {
		t.Fatalf("not resynced: %d then %d", a.Seq, b.Seq)
	}
}

func TestCloseDrainsAndClosesChannels(t *testing.T) {
	r := New(0)
	s, _ := r.Attach(0, 0)
	r.Append(rx("a"))
	r.Append(rx("b"))
	r.Close()
	var n int
	for range s.Frames() {
		n++
	}
	if n != 2 {
		t.Fatalf("drained %d", n)
	}
	if _, err := r.Append(rx("c")); err != ErrClosed {
		t.Fatal("append after close")
	}
	if _, err := r.Attach(0, 0); err != ErrClosed {
		t.Fatal("attach after close")
	}
	s.Close()
	if r.Subscribers() != 0 {
		t.Fatal("subscriber leaked")
	}
}

func TestSubCloseUnblocksAndCallsOnClose(t *testing.T) {
	r := New(0)
	s, _ := r.Attach(0, 1)
	var called sync.WaitGroup
	called.Add(1)
	s.OnClose(called.Done)
	for i := 0; i < 10; i++ {
		r.Append(rx("x"))
	}
	s.Close()
	called.Wait()
	if r.Subscribers() != 0 {
		t.Fatal("not removed")
	}
}

func TestMaxSubscribers(t *testing.T) {
	r := New(0, WithMaxSubscribers(2))
	a, _ := r.Attach(0, 0)
	b, _ := r.Attach(0, 0)
	if _, err := r.Attach(0, 0); err != ErrTooManySubs {
		t.Fatalf("want ErrTooManySubs, got %v", err)
	}
	a.Close()
	b.Close()
}

func TestOnCloseAfterEnd(t *testing.T) {
	r := New(0)
	s, _ := r.Attach(0, 0)
	s.Close()
	ran := false
	s.OnClose(func() { ran = true })
	if !ran {
		t.Fatal("OnClose after end did not run")
	}
}

func TestConcurrentProducersMonotonic(t *testing.T) {
	r := New(1 << 20)
	s, _ := r.Attach(0, 100000)
	defer s.Close()
	var wg sync.WaitGroup
	for p := 0; p < 8; p++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 1000; i++ {
				r.Append(rx("x"))
			}
		}()
	}
	wg.Wait()
	var last uint64
	for last < 8000 {
		f := recv(t, s)
		if f.Seq != last+1 {
			t.Fatalf("seq %d after %d", f.Seq, last)
		}
		last = f.Seq
	}
}

func BenchmarkAppendNoSubs(b *testing.B) {
	r := New(0)
	f := rx("0123456789012345678901234567890123456789")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		r.Append(f)
	}
}

func BenchmarkAppend8Readers(b *testing.B) {
	r := New(0)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		s, _ := r.Attach(0, 1024)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range s.Frames() {
			}
		}()
	}
	f := rx("0123456789012345678901234567890123456789")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Append(f)
	}
	b.StopTimer()
	r.Close()
	wg.Wait()
}

func BenchmarkAppend8StalledReaders(b *testing.B) {
	r := New(0)
	var subs []*Sub
	for i := 0; i < 8; i++ {
		s, _ := r.Attach(0, 1)
		subs = append(subs, s)
	}
	f := rx("0123456789012345678901234567890123456789")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Append(f)
	}
	b.StopTimer()
	for _, s := range subs {
		s.Close()
	}
}
