package ring

import "testing"

func TestAttachFromTail(t *testing.T) {
	r := New(1 << 16)
	defer r.Close()
	// Empty ring: FromTail behaves like live.
	s0, err := r.Attach(FromTail, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer s0.Close()
	for _, d := range []string{"a", "b", "c"} {
		if _, err := r.Append(rx(d)); err != nil {
			t.Fatal(err)
		}
	}
	if f := recv(t, s0); f.Seq != 1 || string(f.Data) != "a" {
		t.Fatalf("%+v", f)
	}
	// Tail inclusive: seq 1 is replayed even though fromSeq-1 would be 0.
	s, err := r.Attach(FromTail, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for want := uint64(1); want <= 3; want++ {
		if f := recv(t, s); f.Seq != want {
			t.Fatalf("got %d want %d", f.Seq, want)
		}
	}
	if _, err := r.Append(rx("d")); err != nil {
		t.Fatal(err)
	}
	if f := recv(t, s); f.Seq != 4 {
		t.Fatal(f.Seq)
	}
}

func TestWithStartSeq(t *testing.T) {
	r := New(1<<16, WithStartSeq(100))
	defer r.Close()
	if r.HeadSeq() != 99 || r.TailSeq() != 100 {
		t.Fatal(r.HeadSeq(), r.TailSeq())
	}
	if seq, _ := r.Append(rx("x")); seq != 100 {
		t.Fatal(seq)
	}
	s, _ := r.Attach(FromTail, 4)
	defer s.Close()
	if f := recv(t, s); f.Seq != 100 {
		t.Fatal(f.Seq)
	}
	if New(1, WithStartSeq(0)).next != 1 {
		t.Fatal("zero ignored")
	}
}
