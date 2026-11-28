package portmgr

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/contracts"
	"github.com/perrosenlind/consoleserver/internal/testutil"
)

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestRingSeqAndReplay(t *testing.T) {
	r := NewRing(1 << 20)
	for i := 0; i < 5; i++ {
		f := r.Append(contracts.AgentFrameRX, []byte{byte('a' + i)})
		if f.Seq != uint64(i+1) {
			t.Fatalf("seq %d", f.Seq)
		}
	}
	tail, head := r.Bounds()
	if tail != 1 || head != 5 {
		t.Fatalf("bounds %d %d", tail, head)
	}
	s := r.Subscribe(3, false)
	defer s.Close()
	fs, err := s.Next(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(fs) != 3 || fs[0].Seq != 3 || string(fs[2].Payload) != "e" {
		t.Fatalf("replay %+v", fs)
	}
	// live
	go r.Append(contracts.AgentFrameRX, []byte("f"))
	fs, err = s.Next(ctxT(t))
	if err != nil || len(fs) != 1 || fs[0].Seq != 6 {
		t.Fatalf("live %+v %v", fs, err)
	}
}

func TestRingLiveOnly(t *testing.T) {
	r := NewRing(1024)
	r.Append(contracts.AgentFrameRX, []byte("old"))
	s := r.Subscribe(0, true)
	defer s.Close()
	r.Append(contracts.AgentFrameRX, []byte("new"))
	fs, _ := s.Next(ctxT(t))
	if len(fs) != 1 || string(fs[0].Payload) != "new" {
		t.Fatalf("%+v", fs)
	}
}

func TestRingEvictionGap(t *testing.T) {
	// budget fits ~4 chunks of 100 bytes (100+64 overhead each)
	r := NewRing(4 * (100 + chunkOverhead))
	data := make([]byte, 100)
	for i := 0; i < 10; i++ {
		r.Append(contracts.AgentFrameRX, data)
	}
	tail, head := r.Bounds()
	if head != 10 || tail != 7 {
		t.Fatalf("bounds tail=%d head=%d", tail, head)
	}
	s := r.Subscribe(2, false)
	defer s.Close()
	fs, err := s.Next(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	if fs[0].Type != contracts.AgentFrameGap {
		t.Fatalf("expected gap first, got %d", fs[0].Type)
	}
	lost, _ := fs[0].GapLost()
	if fs[0].Seq != 2 || lost != 5 {
		t.Fatalf("gap seq=%d lost=%d", fs[0].Seq, lost)
	}
	if fs[1].Seq != fs[0].Seq+lost {
		t.Fatalf("next seq %d", fs[1].Seq)
	}
	if len(fs) != 5 {
		t.Fatalf("len %d", len(fs))
	}
	// from 0 => everything retained, with gap for evicted 1..6
	s0 := r.Subscribe(0, false)
	defer s0.Close()
	fs, _ = s0.Next(ctxT(t))
	if l, _ := fs[0].GapLost(); fs[0].Type != contracts.AgentFrameGap || l != 6 {
		t.Fatalf("from 0: %+v", fs[0])
	}
}

func TestRingFutureSeqStartsAtTail(t *testing.T) {
	r := NewRing(1024)
	r.Append(contracts.AgentFrameRX, []byte("x"))
	s := r.Subscribe(1000, false)
	defer s.Close()
	fs, _ := s.Next(ctxT(t))
	if len(fs) != 1 || fs[0].Seq != 1 {
		t.Fatalf("%+v", fs)
	}
}

// A subscriber that never reads must not slow the writer; when it finally
// reads it gets a gap and then current data.
func TestSlowSubscriberNeverBlocks(t *testing.T) {
	r := NewRing(8 << 10)
	slow := r.Subscribe(0, true)
	defer slow.Close()
	fast := r.Subscribe(0, true)
	defer fast.Close()

	const n = 20000
	var got []uint64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ctx := ctxT(t)
		for {
			fs, err := fast.Next(ctx)
			if err != nil {
				return
			}
			for _, f := range fs {
				if f.Type == contracts.AgentFrameRX {
					got = append(got, f.Seq)
				}
			}
			if len(got) > 0 && got[len(got)-1] == n {
				return
			}
		}
	}()
	start := time.Now()
	for i := 0; i < n; i++ {
		r.Append(contracts.AgentFrameRX, []byte("0123456789abcdef"))
	}
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("writer took %v", el)
	}
	wg.Wait()
	fs, err := slow.Next(ctxT(t))
	if err != nil {
		t.Fatal(err)
	}
	if fs[0].Type != contracts.AgentFrameGap {
		t.Fatal("slow subscriber should get gap")
	}
	lost, _ := fs[0].GapLost()
	if fs[0].Seq != 1 || fs[1].Seq != 1+lost {
		t.Fatalf("gap %d lost %d next %d", fs[0].Seq, lost, fs[1].Seq)
	}
	if slow.Lost() != lost {
		t.Fatal("lost counter")
	}
	// fast subscriber: seqs strictly increasing (gaps allowed but accounted)
	for i := 1; i < len(got); i++ {
		if got[i] <= got[i-1] {
			t.Fatalf("non-monotonic %d after %d", got[i], got[i-1])
		}
	}
}

func TestRingCloseWakesSubscribers(t *testing.T) {
	r := NewRing(1024)
	s := r.Subscribe(0, true)
	errc := make(chan error, 1)
	go func() { _, err := s.Next(context.Background()); errc <- err }()
	time.Sleep(10 * time.Millisecond)
	r.Close()
	select {
	case err := <-errc:
		if !errors.Is(err, ErrClosed) {
			t.Fatal(err)
		}
	case <-time.After(testutil.Timeout(t)):
		t.Fatal("not woken")
	}
}

func TestRingBatchBound(t *testing.T) {
	r := NewRing(4 << 20)
	p := make([]byte, 1024)
	for i := 0; i < 200; i++ {
		r.Append(contracts.AgentFrameRX, p)
	}
	s := r.Subscribe(1, false)
	defer s.Close()
	total := 0
	var last uint64
	for total < 200 {
		fs, err := s.Next(ctxT(t))
		if err != nil {
			t.Fatal(err)
		}
		if len(fs) > maxBatchBytes/1024+1 {
			t.Fatalf("batch too big: %d", len(fs))
		}
		for _, f := range fs {
			if f.Seq != last+1 {
				t.Fatal(fmt.Sprintf("seq %d after %d", f.Seq, last))
			}
			last = f.Seq
		}
		total += len(fs)
	}
}
