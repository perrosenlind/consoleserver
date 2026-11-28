package ring

import (
	"testing"

	"github.com/perrosenlind/consoleserver/internal/contracts"
)

// A FromTail attach on a full ring must not report a gap for frames evicted
// between Attach and the first copy (the session appends its attach event
// right after Attach, which evicts the oldest frame of a full ring).
func TestFromTailFullRingNoSpuriousGap(t *testing.T) {
	for round := 0; round < 50; round++ {
		r := New(4096)
		for i := 0; i < 200; i++ {
			r.Append(rx("x"))
		}
		tail := r.TailSeq()
		s, err := r.Attach(FromTail, 1024)
		if err != nil {
			t.Fatal(err)
		}
		r.Append(rx("attach-1"))
		r.Append(rx("attach-2"))
		head := r.HeadSeq()
		var last uint64
		for last < head {
			f := recv(t, s)
			if f.Dir == contracts.DirEvent {
				t.Fatalf("round %d: unexpected event %+v", round, f.Event)
			}
			if last != 0 && f.Seq != last+1 {
				t.Fatalf("round %d: seq %d after %d", round, f.Seq, last)
			}
			if last == 0 && f.Seq < tail {
				t.Fatalf("round %d: first seq %d before tail %d", round, f.Seq, tail)
			}
			last = f.Seq
		}
		s.Close()
		r.Close()
	}
}

// A non-tail cursor that fell behind still gets a gap with a correct,
// non-empty range whose seq is the last lost seq.
func TestGapRangeIsConsistent(t *testing.T) {
	r := New(1024)
	defer r.Close()
	for i := 0; i < 100; i++ {
		r.Append(rx("0123456789"))
	}
	tail := r.TailSeq()
	s, _ := r.Attach(10, 0)
	defer s.Close()
	g := recv(t, s)
	from, _ := g.Event.Data["from_seq"].(uint64)
	to, _ := g.Event.Data["to_seq"].(uint64)
	if g.Event.Type != contracts.EvGap || from != 11 || to != tail-1 || g.Seq != to || g.Event.Count != to-from+1 || g.Event.Count == 0 {
		t.Fatalf("%+v", g)
	}
	if f := recv(t, s); f.Seq != tail {
		t.Fatal(f.Seq)
	}
}

func TestSnapshotAndSeed(t *testing.T) {
	r := New(1 << 16)
	for _, d := range []string{"a", "b", "c"} {
		r.Append(rx(d))
	}
	snap := r.Snapshot()
	if len(snap) != 3 || snap[0].Seq != 1 || snap[2].Seq != 3 || string(snap[2].Data) != "c" {
		t.Fatalf("%+v", snap)
	}
	r.Close()

	r2 := New(1<<16, WithStartSeq(4), WithSeed(snap))
	defer r2.Close()
	if r2.TailSeq() != 1 || r2.HeadSeq() != 3 || r2.Bytes() != 3*(1+FrameOverhead) {
		t.Fatal(r2.TailSeq(), r2.HeadSeq(), r2.Bytes())
	}
	if seq, _ := r2.Append(rx("d")); seq != 4 {
		t.Fatal(seq)
	}
	s, _ := r2.Attach(FromTail, 8)
	defer s.Close()
	for i, want := range []string{"a", "b", "c", "d"} {
		if f := recv(t, s); f.Seq != uint64(i+1) || string(f.Data) != want {
			t.Fatalf("%d: %+v", i, f)
		}
	}
	// Resume after seq 2 works across the restart.
	s2, _ := r2.Attach(2, 8)
	defer s2.Close()
	if f := recv(t, s2); f.Seq != 3 {
		t.Fatal(f.Seq)
	}
}

func TestSeedRejectsMismatchAndTrims(t *testing.T) {
	frames := func(seqs ...uint64) []contracts.Frame {
		out := make([]contracts.Frame, len(seqs))
		for i, s := range seqs {
			out[i] = contracts.Frame{Seq: s, Dir: contracts.DirRX, Data: []byte("0123456789")}
		}
		return out
	}
	cases := []struct {
		name       string
		start      uint64
		budget     int
		seed       []contracts.Frame
		tail, head uint64
	}{
		{"empty", 5, 1 << 16, nil, 5, 4},
		{"not ending at start-1", 10, 1 << 16, frames(1, 2, 3), 10, 9},
		{"no start seq", 0, 1 << 16, frames(1), 1, 0},
		{"hole keeps newest run", 7, 1 << 16, frames(1, 2, 4, 5, 6), 4, 6},
		{"budget trims oldest", 6, 2 * (10 + FrameOverhead), frames(1, 2, 3, 4, 5), 4, 5},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			opts := []Option{WithSeed(c.seed)}
			if c.start > 0 {
				opts = []Option{WithStartSeq(c.start), WithSeed(c.seed)}
			}
			r := New(c.budget, opts...)
			defer r.Close()
			if r.TailSeq() != c.tail || r.HeadSeq() != c.head {
				t.Fatalf("tail %d head %d", r.TailSeq(), r.HeadSeq())
			}
		})
	}
}
