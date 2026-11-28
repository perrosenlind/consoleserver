package tools

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys"
	"github.com/perrosenlind/consoleserver/internal/agent/netsvc/sys/systest"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestTracerouteArgs(t *testing.T) {
	tests := []struct {
		name string
		req  TracerouteRequest
		want string
		err  bool
	}{
		{name: "defaults", req: TracerouteRequest{Host: "192.0.2.1"}, want: "traceroute -n -q 1 -w 2 -m 30 -4 -- 192.0.2.1"},
		{name: "iface v6", req: TracerouteRequest{Host: "2001:db8::1", Iface: "eth0", MaxHops: 5, Wait: contracts.Duration(3 * time.Second), IPv6: true},
			want: "traceroute -n -q 1 -w 3 -m 5 -6 -i eth0 -- 2001:db8::1"},
		{name: "wait clamped", req: TracerouteRequest{Host: "h.example", Wait: contracts.Duration(time.Hour)}, want: "traceroute -n -q 1 -w 10 -m 30 -4 -- h.example"},
		{name: "bad host", req: TracerouteRequest{Host: "-f"}, err: true},
		{name: "bad iface", req: TracerouteRequest{Host: "192.0.2.1", Iface: "a b"}, err: true},
		{name: "hops too many", req: TracerouteRequest{Host: "192.0.2.1", MaxHops: 65}, err: true},
		{name: "hops negative", req: TracerouteRequest{Host: "192.0.2.1", MaxHops: -2}, err: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := TracerouteArgs(tc.req)
			if tc.err {
				if err == nil {
					t.Fatal("want error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(c.Argv(), " "); got != tc.want {
				t.Fatalf("got %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestParseHop(t *testing.T) {
	tests := []struct {
		line string
		want Hop
		ok   bool
	}{
		{" 1  192.0.2.1  0.512 ms", Hop{Type: "hop", TTL: 1, Addr: "192.0.2.1", RTTMs: 0.512}, true},
		{"12  198.51.100.7  10.25 ms !H", Hop{Type: "hop", TTL: 12, Addr: "198.51.100.7", RTTMs: 10.25, Note: "!H"}, true},
		{" 3  *", Hop{Type: "hop", TTL: 3, Timeout: true}, true},
		{" 4  2001:db8::1  1.000 ms", Hop{Type: "hop", TTL: 4, Addr: "2001:db8::1", RTTMs: 1}, true},
		{"traceroute to 192.0.2.1 (192.0.2.1), 30 hops max, 60 byte packets", Hop{}, false},
		{"", Hop{}, false},
		{" 5   ", Hop{}, false},
		{"99999999999999999999 x", Hop{}, false},
	}
	for _, tc := range tests {
		got, ok := ParseHop(tc.line)
		if ok != tc.ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParseHop(%q) = %+v,%v want %+v,%v", tc.line, got, ok, tc.want, tc.ok)
		}
	}
}

func TestTargetAddr(t *testing.T) {
	if got := targetAddr("traceroute to h.example (192.0.2.9), 30 hops max", "h.example"); got != "192.0.2.9" {
		t.Fatal(got)
	}
	if got := targetAddr("", "192.0.2.1"); got != "192.0.2.1" {
		t.Fatal(got)
	}
}

const traceOut = `traceroute to target.example (192.0.2.9), 30 hops max, 60 byte packets
 1  192.0.2.1  0.400 ms
 2  *
 3  192.0.2.9  2.100 ms
`

func traceKit(script func(p *systest.Process), startErr error) (*Toolkit, *systest.Runner) {
	r := systest.NewRunner()
	r.StartHook = func(c sys.Cmd, p *systest.Process) error {
		if startErr != nil {
			return startErr
		}
		go script(p)
		return nil
	}
	return &Toolkit{Runner: r}, r
}

func TestTraceroute(t *testing.T) {
	kit, r := traceKit(func(p *systest.Process) {
		p.WriteStdout(traceOut)
		p.Exit(nil)
	}, nil)
	var hops []Hop
	sum, err := kit.Traceroute(context.Background(), TracerouteRequest{Host: "target.example", Iface: "eth1"}, func(ev any) error {
		hops = append(hops, ev.(Hop))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(hops) != 3 || !hops[1].Timeout || hops[2].Addr != "192.0.2.9" {
		t.Fatalf("hops = %+v", hops)
	}
	if !sum.Reached || sum.Hops != 3 || !strings.HasPrefix(sum.Header, "traceroute to") {
		t.Fatalf("sum = %+v", sum)
	}
	if got := r.CommandLines()[0]; got != "traceroute -n -q 1 -w 2 -m 30 -4 -i eth1 -- target.example" {
		t.Fatal(got)
	}
}

func TestTracerouteErrors(t *testing.T) {
	t.Run("invalid", func(t *testing.T) {
		kit, _ := traceKit(nil, nil)
		if _, err := kit.Traceroute(context.Background(), TracerouteRequest{Host: ""}, nil); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("no runner", func(t *testing.T) {
		if _, err := (&Toolkit{}).Traceroute(context.Background(), TracerouteRequest{Host: "192.0.2.1"}, nil); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("start fails", func(t *testing.T) {
		kit, _ := traceKit(nil, errors.New("not installed"))
		_, err := kit.Traceroute(context.Background(), TracerouteRequest{Host: "192.0.2.1"}, nil)
		var ce *contracts.Error
		if !errors.As(err, &ce) || ce.Code != contracts.ErrUnavailable {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("exit error", func(t *testing.T) {
		kit, _ := traceKit(func(p *systest.Process) {
			p.WriteStdout("traceroute: unknown host\n")
			p.Exit(&sys.ExitError{Cmd: "traceroute", ExitCode: 2})
		}, nil)
		if _, err := kit.Traceroute(context.Background(), TracerouteRequest{Host: "192.0.2.1"}, nil); err == nil {
			t.Fatal("want error")
		}
	})
	t.Run("non-exit error after hops is ok", func(t *testing.T) {
		kit, _ := traceKit(func(p *systest.Process) {
			p.WriteStdout(" 1  192.0.2.1  1 ms\n")
			p.Exit(errors.New("wait: weird"))
		}, nil)
		if _, err := kit.Traceroute(context.Background(), TracerouteRequest{Host: "192.0.2.1"}, nil); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("emit abort kills", func(t *testing.T) {
		kit, r := traceKit(func(p *systest.Process) {
			p.WriteStdout(traceOut)
			<-time.After(5 * time.Second)
			p.Exit(nil)
		}, nil)
		_, err := kit.Traceroute(context.Background(), TracerouteRequest{Host: "192.0.2.9"}, func(any) error { return errors.New("gone") })
		if err == nil || err.Error() != "gone" {
			t.Fatalf("err = %v", err)
		}
		if len(r.LastProc().Signals()) == 0 {
			t.Fatal("process not killed")
		}
	})
	t.Run("line cap", func(t *testing.T) {
		kit, r := traceKit(func(p *systest.Process) {
			for i := 1; i <= 50; i++ {
				p.WriteStdout(" 1  192.0.2.1  1 ms\n")
			}
			p.Exit(nil)
		}, nil)
		n := 0
		sum, err := kit.Traceroute(context.Background(), TracerouteRequest{Host: "192.0.2.9", MaxHops: 2}, func(any) error { n++; return nil })
		if err != nil {
			t.Fatal(err)
		}
		if n != 10 || sum.Hops != 10 {
			t.Fatalf("n=%d sum=%+v", n, sum)
		}
		_ = r
	})
	t.Run("cancel", func(t *testing.T) {
		kit, _ := traceKit(func(p *systest.Process) {}, nil)
		ctx, cancel := context.WithCancel(context.Background())
		go func() { time.Sleep(20 * time.Millisecond); cancel() }()
		_, err := kit.Traceroute(ctx, TracerouteRequest{Host: "192.0.2.9"}, nil)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
	})
}
