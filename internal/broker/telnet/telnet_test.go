package telnet

import (
	"bytes"
	"reflect"
	"testing"
)

func TestEscape(t *testing.T) {
	cases := []struct{ in, want []byte }{
		{nil, nil},
		{[]byte("abc"), []byte("abc")},
		{[]byte{0xff}, []byte{0xff, 0xff}},
		{[]byte{1, 0xff, 2, 0xff}, []byte{1, 0xff, 0xff, 2, 0xff, 0xff}},
	}
	for _, c := range cases {
		if got := Escape(nil, c.in); !bytes.Equal(got, c.want) {
			t.Errorf("Escape(%v)=%v want %v", c.in, got, c.want)
		}
	}
}

func TestNegotiateSubneg(t *testing.T) {
	if !bytes.Equal(Negotiate(DO, OptComPort), []byte{IAC, DO, 44}) {
		t.Fatal("negotiate")
	}
	want := []byte{IAC, SB, 44, 1, 0, 0xff, 0xff, 2, IAC, SE}
	if got := Subneg(44, []byte{1, 0, 0xff, 2}); !bytes.Equal(got, want) {
		t.Fatalf("subneg %v", got)
	}
}

type result struct {
	data []byte
	cmds []Command
}

func parseAll(p *Parser, chunks [][]byte) result {
	var r result
	for _, c := range chunks {
		r.data = p.Feed(c, r.data, func(cmd Command) {
			cmd.Sub = append([]byte(nil), cmd.Sub...)
			if len(cmd.Sub) == 0 {
				cmd.Sub = nil
			}
			r.cmds = append(r.cmds, cmd)
		})
	}
	return r
}

func TestParserAllSplits(t *testing.T) {
	stream := []byte{'a', IAC, IAC, 'b', IAC, WILL, OptBinary, 'c', IAC, NOP,
		IAC, SB, OptComPort, 1, 0, IAC, IAC, 0x10, IAC, SE, '\r', 0, 'd', IAC, DO, OptSGA}
	wantData := []byte{'a', 0xff, 'b', 'c', '\r', 'd'}
	wantCmds := []Command{
		{Verb: WILL, Option: OptBinary},
		{Verb: NOP},
		{Verb: SB, Option: OptComPort, Sub: []byte{1, 0, 0xff, 0x10}},
		{Verb: DO, Option: OptSGA},
	}
	for i := 0; i <= len(stream); i++ {
		for j := i; j <= len(stream); j++ {
			p := &Parser{StripCRNUL: true}
			r := parseAll(p, [][]byte{stream[:i], stream[i:j], stream[j:]})
			if !bytes.Equal(r.data, wantData) {
				t.Fatalf("split %d,%d data %v", i, j, r.data)
			}
			if !reflect.DeepEqual(r.cmds, wantCmds) {
				t.Fatalf("split %d,%d cmds %+v", i, j, r.cmds)
			}
		}
	}
}

func TestParserCRNUL(t *testing.T) {
	in := []byte{'\r', 0, 'x', '\r', '\n'}
	p := &Parser{}
	if got := p.Feed(in, nil, nil); !bytes.Equal(got, in) {
		t.Fatalf("binary mode altered data: %v", got)
	}
	p = &Parser{StripCRNUL: true}
	if got := p.Feed(in, nil, nil); !bytes.Equal(got, []byte{'\r', 'x', '\r', '\n'}) {
		t.Fatalf("strip: %v", got)
	}
	// NUL not after CR is kept.
	if got := (&Parser{StripCRNUL: true}).Feed([]byte{0, 'a'}, nil, nil); !bytes.Equal(got, []byte{0, 'a'}) {
		t.Fatal(got)
	}
}

func TestParserOverflowAndMalformed(t *testing.T) {
	p := &Parser{}
	in := append([]byte{IAC, SB, 24}, bytes.Repeat([]byte{'x'}, MaxSubneg+10)...)
	in = append(in, IAC, SE, 'z')
	var n int
	got := p.Feed(in, nil, func(Command) { n++ })
	if n != 0 || !bytes.Equal(got, []byte{'z'}) {
		t.Fatalf("overflow: cmds=%d data=%v", n, got)
	}
	// IAC <other> inside SB is lenient.
	var cmd Command
	p.Feed([]byte{IAC, SB, 1, 'a', IAC, 'b', IAC, SE}, nil, func(c Command) { cmd = c })
	if !bytes.Equal(cmd.Sub, []byte{'a', 'b'}) {
		t.Fatalf("malformed sb %v", cmd.Sub)
	}
	// nil callback must not panic
	p.Feed([]byte{IAC, WILL, 1, IAC, NOP, IAC, SB, 1, IAC, SE}, nil, nil)
}

func TestOptionsNoLoop(t *testing.T) {
	o := &Options{
		AcceptLocal:  func(opt byte) bool { return opt == OptBinary },
		AcceptRemote: func(opt byte) bool { return opt == OptComPort },
	}
	cases := []struct {
		c    Command
		want []byte
	}{
		{Command{Verb: WILL, Option: OptComPort}, []byte{IAC, DO, 44}},
		{Command{Verb: WILL, Option: OptComPort}, nil}, // no change, no reply
		{Command{Verb: WILL, Option: OptEcho}, []byte{IAC, DONT, 1}},
		{Command{Verb: WONT, Option: OptEcho}, nil},
		{Command{Verb: WONT, Option: OptComPort}, []byte{IAC, DONT, 44}},
		{Command{Verb: DO, Option: OptBinary}, []byte{IAC, WILL, 0}},
		{Command{Verb: DO, Option: OptBinary}, nil},
		{Command{Verb: DO, Option: OptNAWS}, []byte{IAC, WONT, 31}},
		{Command{Verb: DONT, Option: OptNAWS}, nil},
		{Command{Verb: DONT, Option: OptBinary}, []byte{IAC, WONT, 0}},
		{Command{Verb: NOP}, nil},
	}
	for i, c := range cases {
		if got := o.Handle(c.c); !bytes.Equal(got, c.want) {
			t.Fatalf("case %d: got %v want %v", i, got, c.want)
		}
	}
	var zero Options
	if got := zero.Handle(Command{Verb: DO, Option: 3}); !bytes.Equal(got, []byte{IAC, WONT, 3}) {
		t.Fatal("zero value should refuse")
	}
}

func TestOptionsRequest(t *testing.T) {
	var o Options
	steps := []struct {
		verb, opt byte
		want      []byte
	}{
		{WILL, 3, []byte{IAC, WILL, 3}}, {WILL, 3, nil},
		{WONT, 3, []byte{IAC, WONT, 3}}, {WONT, 3, nil},
		{DO, 3, []byte{IAC, DO, 3}}, {DO, 3, nil},
		{DONT, 3, []byte{IAC, DONT, 3}}, {DONT, 3, nil},
		{NOP, 3, nil},
	}
	for i, s := range steps {
		if got := o.Request(s.verb, s.opt); !bytes.Equal(got, s.want) {
			t.Fatalf("step %d: %v", i, got)
		}
	}
	o.Request(WILL, 1)
	o.Request(DO, 2)
	if !o.Local(1) || !o.Remote(2) || o.Local(2) {
		t.Fatal("state accessors")
	}
	// Peer confirming our request causes no further reply.
	if got := o.Handle(Command{Verb: DO, Option: 1}); got != nil {
		t.Fatal("ack of our WILL produced reply")
	}
}
