package notify

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/events"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type fakeSecrets map[string]string

func (f fakeSecrets) ResolveSecret(_ context.Context, ref string) (string, error) {
	v, ok := f[ref]
	if !ok {
		return "", errors.New("no such secret")
	}
	return v, nil
}

type fakePub struct {
	mu  sync.Mutex
	evs []contracts.Event
}

func (p *fakePub) Publish(_ context.Context, ev contracts.Event) (contracts.Event, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.evs = append(p.evs, ev)
	return ev, nil
}

func (p *fakePub) types() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, e := range p.evs {
		out = append(out, e.Type)
	}
	return out
}

type fakePersister struct {
	targets []Target
	routes  []Route
	err     error
	saved   int
	deleted int
}

func (f *fakePersister) Load(context.Context) ([]Target, []Route, error) {
	return f.targets, f.routes, f.err
}
func (f *fakePersister) SaveTarget(context.Context, Target) error   { f.saved++; return f.err }
func (f *fakePersister) DeleteTarget(context.Context, string) error { f.deleted++; return f.err }
func (f *fakePersister) SaveRoute(context.Context, Route) error     { f.saved++; return f.err }
func (f *fakePersister) DeleteRoute(context.Context, string) error  { f.deleted++; return f.err }

func newSvc(t *testing.T, cfg Config) *Service {
	t.Helper()
	if cfg.BaseBackoff == 0 {
		cfg.BaseBackoff = 10 * time.Millisecond
	}
	s, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func runSvc(t *testing.T, s *Service) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

func webhookTarget(url string) Target {
	return Target{Name: "hook", Type: TypeWebhook, Enabled: true, Webhook: &Webhook{URL: url}}
}

func ev() contracts.Event {
	return contracts.Event{ID: "ev_1", TS: time.Unix(10, 0).UTC(), Severity: "error", Category: "health",
		Type: "health.undervoltage", Message: `say "hi"`, Data: map[string]any{"k": "v", "n": 3.0}}
}

func lastDelivery(s *Service) Delivery {
	d := s.Deliveries("", 1)
	if len(d) == 0 {
		return Delivery{}
	}
	return d[0]
}

func TestWebhookRetryThenSuccess(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(502)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	pub := &fakePub{}
	s := newSvc(t, Config{Pub: pub})
	tg, err := s.PutTarget(context.Background(), webhookTarget(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	runSvc(t, s)
	if err := s.Notify(context.Background(), tg.ID, ev()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return lastDelivery(s).State == StateDelivered })
	if d := lastDelivery(s); d.Attempts != 3 || d.StatusCode != 200 {
		t.Fatalf("delivery %+v", d)
	}
	waitFor(t, func() bool { return len(pub.types()) == 1 })
	if pub.types()[0] != "notify.delivered" {
		t.Fatal(pub.types())
	}
}

func TestWebhook4xxNotRetried(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(400)
		_, _ = w.Write([]byte("bad"))
	}))
	defer srv.Close()
	pub := &fakePub{}
	s := newSvc(t, Config{Pub: pub})
	tg, _ := s.PutTarget(context.Background(), webhookTarget(srv.URL))
	runSvc(t, s)
	_ = s.Notify(context.Background(), tg.ID, ev())
	waitFor(t, func() bool { return lastDelivery(s).State == StateFailed })
	time.Sleep(50 * time.Millisecond)
	if calls.Load() != 1 {
		t.Fatalf("calls=%d", calls.Load())
	}
	d := lastDelivery(s)
	if d.StatusCode != 400 || !strings.Contains(d.Error, "bad") {
		t.Fatalf("%+v", d)
	}
	waitFor(t, func() bool { return len(pub.types()) == 1 && pub.types()[0] == "notify.failed" })
}

func TestWebhookRetriesExhausted(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(503)
	}))
	defer srv.Close()
	s := newSvc(t, Config{})
	one := 1
	tg := webhookTarget(srv.URL)
	tg.MaxRetries = &one
	tg, _ = s.PutTarget(context.Background(), tg)
	runSvc(t, s)
	_ = s.Notify(context.Background(), tg.ID, ev())
	waitFor(t, func() bool { return lastDelivery(s).State == StateFailed })
	if calls.Load() != 2 {
		t.Fatalf("calls=%d", calls.Load())
	}
}

func TestWebhookHMACTokenHeadersTemplate(t *testing.T) {
	type got struct {
		h    http.Header
		body []byte
		meth string
	}
	ch := make(chan got, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- got{r.Header.Clone(), b, r.Method}
	}))
	defer srv.Close()
	s := newSvc(t, Config{Secrets: fakeSecrets{"tok": "T0K", "key": "s3cret"}})
	tg := webhookTarget(srv.URL)
	tg.Webhook.Method = "put"
	tg.Webhook.Headers = map[string]string{"X-Custom": "1"}
	tg.Webhook.TokenRef = "tok"
	tg.Webhook.HMACSecretRef = "key"
	tg.Webhook.Template = `{"text":"${event.message}","sev":"${event.severity}","n":${event.data.n},"d":${event.data}}`
	tg, err := s.PutTarget(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	runSvc(t, s)
	_ = s.Notify(context.Background(), tg.ID, ev())
	g := <-ch
	if g.meth != "PUT" || g.h.Get("Authorization") != "Bearer T0K" || g.h.Get("X-Custom") != "1" ||
		g.h.Get("X-CSD-Event-Id") != "ev_1" || g.h.Get("Content-Type") != "application/json" {
		t.Fatalf("headers %v %s", g.h, g.meth)
	}
	if want := "sha256=" + Sign([]byte("s3cret"), g.body); g.h.Get("X-CSD-Signature") != want {
		t.Fatalf("sig %q want %q", g.h.Get("X-CSD-Signature"), want)
	}
	var m map[string]any
	if err := json.Unmarshal(g.body, &m); err != nil {
		t.Fatal(err, string(g.body))
	}
	if m["text"] != `say "hi"` || m["n"] != 3.0 || m["sev"] != "error" {
		t.Fatalf("%v", m)
	}
}

func TestWebhookDefaultBodyAndGET(t *testing.T) {
	ch := make(chan *http.Request, 2)
	bodies := make(chan []byte, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- r
		bodies <- b
	}))
	defer srv.Close()
	s := newSvc(t, Config{})
	tg, _ := s.PutTarget(context.Background(), webhookTarget(srv.URL))
	d, err := s.Test(context.Background(), tg.ID)
	if err != nil || d.State != StateDelivered {
		t.Fatalf("%v %+v", err, d)
	}
	<-ch
	var e contracts.Event
	if err := json.Unmarshal(<-bodies, &e); err != nil || e.Type != "notify.test" {
		t.Fatalf("%v %+v", err, e)
	}
	g := webhookTarget(srv.URL)
	g.Webhook.Method = "GET"
	g, _ = s.PutTarget(context.Background(), g)
	if d, _ := s.Test(context.Background(), g.ID); d.State != StateDelivered {
		t.Fatal(d)
	}
	r := <-ch
	if r.Method != "GET" || len(<-bodies) != 0 {
		t.Fatal("GET with body")
	}
}

func TestSecretErrorsArePermanent(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer srv.Close()
	for _, cfg := range []Config{{}, {Secrets: fakeSecrets{}}} {
		s := newSvc(t, cfg)
		tg := webhookTarget(srv.URL)
		tg.Webhook.TokenRef = "missing"
		tg, _ = s.PutTarget(context.Background(), tg)
		d, _ := s.Test(context.Background(), tg.ID)
		if d.State != StateFailed || !strings.Contains(d.Error, "missing") {
			t.Fatalf("%+v", d)
		}
		h := webhookTarget(srv.URL)
		h.Webhook.HMACSecretRef = "missing"
		h, _ = s.PutTarget(context.Background(), h)
		if d, _ := s.Test(context.Background(), h.ID); d.State != StateFailed {
			t.Fatal(d)
		}
		if retryable(0, errPermanent{errors.New("x")}) {
			t.Fatal("permanent retryable")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("request sent despite secret failure")
	}
}

func TestNtfyFormat(t *testing.T) {
	type got struct {
		path string
		h    http.Header
		body string
	}
	ch := make(chan got, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		ch <- got{r.URL.Path, r.Header.Clone(), string(b)}
	}))
	defer srv.Close()
	s := newSvc(t, Config{Secrets: fakeSecrets{"nt": "NTOK"}})
	tg, err := s.PutTarget(context.Background(), Target{Name: "phone", Type: TypeNtfy, Enabled: true,
		Ntfy: &Ntfy{Server: srv.URL + "/", Topic: "lab-alerts", Tags: []string{"warning", "pi"}, TokenRef: "nt"}})
	if err != nil {
		t.Fatal(err)
	}
	runSvc(t, s)
	_ = s.Notify(context.Background(), tg.ID, ev())
	g := <-ch
	if g.path != "/lab-alerts" || g.body != `say "hi"` {
		t.Fatalf("%+v", g)
	}
	if g.h.Get("Title") != "[error] health.undervoltage" || g.h.Get("Priority") != "4" ||
		g.h.Get("Tags") != "warning,pi,health" || g.h.Get("Authorization") != "Bearer NTOK" {
		t.Fatalf("%v", g.h)
	}
	// custom templates + explicit priority + empty message fallback
	tg.Ntfy.Priority = 1
	tg.Ntfy.Title = "T ${event.id}\nx"
	tg.Ntfy.Message = "${event.data.missing}"
	tg.Ntfy.TokenRef = ""
	if _, err := s.PutTarget(context.Background(), tg); err != nil {
		t.Fatal(err)
	}
	_ = s.Notify(context.Background(), tg.ID, ev())
	g = <-ch
	if g.h.Get("Title") != "T ev_1 x" || g.h.Get("Priority") != "1" || g.body != "health.undervoltage" || g.h.Get("Authorization") != "" {
		t.Fatalf("%+v", g)
	}
}

func TestNtfyBadTemplate(t *testing.T) {
	s := newSvc(t, Config{})
	for _, n := range []*Ntfy{{Title: "${nope}"}, {Message: "${event.x"}} {
		n.Server, n.Topic = "http://192.0.2.1", "t"
		if _, err := s.buildNtfy(context.Background(), n, ev()); err == nil {
			t.Fatal("expected error")
		}
	}
}

func TestSeverityPriority(t *testing.T) {
	for sev, want := range map[string]int{"critical": 5, "error": 4, "warning": 4, "notice": 3, "info": 3, "debug": 2, "": 3} {
		if got := SeverityPriority(sev); got != want {
			t.Errorf("%s: %d", sev, got)
		}
	}
}

func TestHeaderSafe(t *testing.T) {
	if headerSafe("a\r\nb") != "a  b" {
		t.Fatal()
	}
	if len(headerSafe(strings.Repeat("x", 400))) != 250 {
		t.Fatal()
	}
}

func TestTemplates(t *testing.T) {
	e := ev()
	e.SessionID, e.AdapterID, e.DeviceID, e.Source = "s1", "a1", "d1", contracts.SourceTrigger
	tests := []struct {
		tpl, want string
		json      bool
		err       bool
	}{
		{tpl: "${event.id}|${event.ts}|${event.category}|${event.type}|${event.session_id}|${event.adapter_id}|${event.device_id}|${event.source}",
			want: "ev_1|1970-01-01T00:00:10Z|health|health.undervoltage|s1|a1|d1|TRIGGER"},
		{tpl: "${event.data.k} ${event.data.n} [${event.data.none}]", want: "v 3 []"},
		{tpl: `{"m":"${event.message}"}`, want: `{"m":"say \"hi\""}`, json: true},
		{tpl: `{"e":${event.json}}`, json: true},
		{tpl: `{"m":"${event.bogus}"}`, json: true, err: true},
		{tpl: `{"m":"${event.message"}`, json: true, err: true},
		{tpl: `{"m":${event.message}}`, json: true, err: true}, // unquoted string -> invalid JSON
		{tpl: `not json`, json: true, err: true},
	}
	for _, tc := range tests {
		var got string
		var err error
		if tc.json {
			var b []byte
			b, err = RenderJSON(tc.tpl, e)
			got = string(b)
		} else {
			got, err = RenderText(tc.tpl, e)
		}
		if (err != nil) != tc.err {
			t.Errorf("%q: err=%v", tc.tpl, err)
			continue
		}
		if tc.want != "" && got != tc.want {
			t.Errorf("%q: got %q", tc.tpl, got)
		}
	}
	// missing data outside a string renders null; inside a string, empty
	if b, err := RenderJSON(`{"a":${event.data.none},"b":"${event.data.none}","c":"\"${event.id}"}`, e); err != nil ||
		string(b) != `{"a":null,"b":"","c":"\"ev_1"}` {
		t.Fatalf("%s %v", b, err)
	}
	for tpl, ok := range map[string]bool{
		`{"n":${event.data.n},"s":"${event.message}"}`: true,
		`{"d":${event.data},"j":${event.json}}`:        true,
		`{"x":"${event.nope}"}`:                        false,
		`{"x":"${event.id"}`:                           false,
		`{`:                                            false,
	} {
		if err := ValidateJSONTemplate(tpl); (err == nil) != ok {
			t.Errorf("validate %q: %v", tpl, err)
		}
	}
	// non-marshalable data value falls back to fmt.Sprint
	e.Data["ch"] = make(chan int)
	if v, raw, ok := lookup(e, "event.data.ch"); !ok || raw || v == "" {
		t.Fatal(v, raw, ok)
	}
}

func TestTargetValidate(t *testing.T) {
	neg := -1
	big := MaxRetries + 1
	manyHeaders := map[string]string{}
	for i := 0; i < MaxHeaders+1; i++ {
		manyHeaders[string(rune('a'+i%26))+strings.Repeat("x", i)] = "v"
	}
	manyTags := make([]string, 17)
	wh := func(f func(*Target)) Target {
		t := webhookTarget("https://198.51.100.1/hook")
		f(&t)
		return t
	}
	nt := func(f func(*Target)) Target {
		t := Target{Name: "n", Type: TypeNtfy, Ntfy: &Ntfy{Server: "https://198.51.100.1", Topic: "t"}}
		f(&t)
		return t
	}
	tests := []struct {
		name string
		t    Target
		ok   bool
	}{
		{"webhook ok", wh(func(*Target) {}), true},
		{"ntfy ok", nt(func(*Target) {}), true},
		{"no name", wh(func(t *Target) { t.Name = " " }), false},
		{"neg rate", wh(func(t *Target) { t.RateMax = -1 }), false},
		{"rate per default", wh(func(t *Target) { t.RateMax = 5 }), true},
		{"neg retries", wh(func(t *Target) { t.MaxRetries = &neg }), false},
		{"big retries", wh(func(t *Target) { t.MaxRetries = &big }), false},
		{"timeout", wh(func(t *Target) { t.Timeout = contracts.Duration(time.Hour) }), false},
		{"bad type", Target{Name: "x", Type: "smtp"}, false},
		{"webhook missing cfg", Target{Name: "x", Type: TypeWebhook}, false},
		{"webhook with ntfy", wh(func(t *Target) { t.Ntfy = &Ntfy{} }), false},
		{"bad method", wh(func(t *Target) { t.Webhook.Method = "DELETE" }), false},
		{"bad url", wh(func(t *Target) { t.Webhook.URL = "ftp://x" }), false},
		{"no host", wh(func(t *Target) { t.Webhook.URL = "http://" }), false},
		{"many headers", wh(func(t *Target) { t.Webhook.Headers = manyHeaders }), false},
		{"bad header", wh(func(t *Target) { t.Webhook.Headers = map[string]string{"A B": "v"} }), false},
		{"bad header value", wh(func(t *Target) { t.Webhook.Headers = map[string]string{"A": "v\n"} }), false},
		{"long template", wh(func(t *Target) { t.Webhook.Template = strings.Repeat(" ", MaxTemplateLen+1) }), false},
		{"bad template", wh(func(t *Target) { t.Webhook.Template = "{" }), false},
		{"ntfy missing cfg", Target{Name: "x", Type: TypeNtfy}, false},
		{"ntfy bad server", nt(func(t *Target) { t.Ntfy.Server = "x" }), false},
		{"ntfy bad topic", nt(func(t *Target) { t.Ntfy.Topic = "a/b" }), false},
		{"ntfy prio", nt(func(t *Target) { t.Ntfy.Priority = 6 }), false},
		{"ntfy many tags", nt(func(t *Target) { t.Ntfy.Tags = manyTags }), false},
		{"ntfy bad tag", nt(func(t *Target) { t.Ntfy.Tags = []string{"a,b"} }), false},
		{"ntfy long title", nt(func(t *Target) { t.Ntfy.Title = strings.Repeat("x", 1025) }), false},
	}
	for _, tc := range tests {
		err := tc.t.Validate()
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	tg := wh(func(*Target) {})
	_ = tg.Validate()
	if tg.Webhook.Method != "POST" || tg.Webhook.HMACHeader != "X-CSD-Signature" || tg.RateMax != 30 || tg.retries() != 3 || tg.timeout() != 10*time.Second {
		t.Fatalf("%+v", tg)
	}
}

func TestRouteValidate(t *testing.T) {
	for _, tc := range []struct {
		r  Route
		ok bool
	}{
		{Route{Name: "r", Targets: []string{"a"}}, true},
		{Route{Targets: []string{"a"}}, false},
		{Route{Name: "r"}, false},
		{Route{Name: "r", Targets: []string{"a"}, Filter: events.Filter{MinSeverity: "loud"}}, false},
	} {
		if err := tc.r.Validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc.r, err)
		}
	}
}

func TestRateLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	now := time.Unix(1000, 0)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	pub := &fakePub{}
	s := newSvc(t, Config{Now: clock, Pub: pub})
	tg := webhookTarget(srv.URL)
	tg.RateMax, tg.RatePer = 2, contracts.Duration(time.Minute)
	tg, _ = s.PutTarget(context.Background(), tg)
	for i := 0; i < 2; i++ {
		if err := s.Notify(context.Background(), tg.ID, ev()); err != nil {
			t.Fatal(err)
		}
	}
	err := s.Notify(context.Background(), tg.ID, ev())
	var ce *contracts.Error
	if !errors.As(err, &ce) || ce.Code != contracts.ErrResourceLimit {
		t.Fatalf("want resource_limit, got %v", err)
	}
	if lastDelivery(s).State != StateRateLimited || pub.types()[0] != "notify.rate_limited" {
		t.Fatal(lastDelivery(s), pub.types())
	}
	mu.Lock()
	now = now.Add(time.Minute)
	mu.Unlock()
	if err := s.Notify(context.Background(), tg.ID, ev()); err != nil {
		t.Fatal(err)
	}
}

func TestQueueFullDrops(t *testing.T) {
	s := newSvc(t, Config{QueueSize: 1})
	tg, _ := s.PutTarget(context.Background(), webhookTarget("http://192.0.2.1/"))
	if err := s.Notify(context.Background(), tg.ID, ev()); err != nil {
		t.Fatal(err)
	}
	err := s.Notify(context.Background(), tg.ID, ev())
	if err == nil || s.Dropped() != 1 || lastDelivery(s).State != StateDropped {
		t.Fatal(err, s.Dropped(), lastDelivery(s))
	}
}

func TestNotifyUnknownAndDisabled(t *testing.T) {
	s := newSvc(t, Config{})
	if err := s.Notify(context.Background(), "nope", ev()); err == nil {
		t.Fatal("expected not found")
	}
	tg := webhookTarget("http://192.0.2.1/")
	tg.Enabled = false
	tg, _ = s.PutTarget(context.Background(), tg)
	if err := s.Notify(context.Background(), tg.ID, ev()); err != nil || len(s.Deliveries("", 10)) != 0 {
		t.Fatal(err)
	}
}

func TestRoutingAndLoopPrevention(t *testing.T) {
	got := make(chan string, 10)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Get("X-CSD-Event-Id")
	}))
	defer srv.Close()
	store := events.NewMemStore(events.Options{})
	s := newSvc(t, Config{Sub: store, Pub: store})
	a, _ := s.PutTarget(context.Background(), webhookTarget(srv.URL))
	b, _ := s.PutTarget(context.Background(), webhookTarget(srv.URL))
	if _, err := s.PutRoute(context.Background(), Route{Name: "bad", Targets: []string{"nope"}}); err == nil {
		t.Fatal("unknown target accepted")
	}
	r1, err := s.PutRoute(context.Background(), Route{Name: "health", Enabled: true, Targets: []string{a.ID, b.ID},
		Filter: events.Filter{Categories: []string{"health"}, MinSeverity: "warning"}})
	if err != nil {
		t.Fatal(err)
	}
	// overlapping route to same target is de-duplicated
	_, _ = s.PutRoute(context.Background(), Route{Name: "all", Enabled: true, Targets: []string{a.ID}})
	_, _ = s.PutRoute(context.Background(), Route{Name: "off", Enabled: false, Targets: []string{b.ID}})
	if n := s.Route(context.Background(), contracts.Event{Category: "notify", Type: "notify.delivered"}); n != 0 {
		t.Fatal("notify category routed")
	}
	runSvc(t, s)
	waitFor(t, func() bool { return store.Stats().Subscribers == 1 })
	e, _ := store.Publish(context.Background(), contracts.Event{Category: "health", Type: "health.temp", Severity: "critical"})
	for i := 0; i < 2; i++ {
		select {
		case id := <-got:
			if id != e.ID {
				t.Fatal(id)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("not delivered")
		}
	}
	// low severity only hits the catch-all route -> target a
	if n := s.Route(context.Background(), contracts.Event{ID: "x", Category: "health", Type: "t", Severity: "info"}); n != 1 {
		t.Fatalf("n=%d", n)
	}
	// delivery status events (category notify) must not cause further deliveries
	time.Sleep(100 * time.Millisecond)
	for len(got) > 0 {
		<-got
	}
	time.Sleep(100 * time.Millisecond)
	if len(got) != 0 {
		t.Fatal("feedback loop")
	}
	if len(s.ListRoutes()) != 3 {
		t.Fatal(s.ListRoutes())
	}
	r1.Name = "renamed"
	if _, err := s.PutRoute(context.Background(), r1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutRoute(context.Background(), Route{ID: "nrt_x", Name: "x", Targets: []string{a.ID}}); err == nil {
		t.Fatal("update unknown route")
	}
	if err := s.DeleteRoute(context.Background(), r1.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteRoute(context.Background(), r1.ID); err == nil {
		t.Fatal("double delete")
	}
	if _, err := s.PutRoute(context.Background(), Route{}); err == nil {
		t.Fatal("invalid route")
	}
}

func TestTargetCRUDAndPersister(t *testing.T) {
	p := &fakePersister{targets: []Target{webhookTarget("https://198.51.100.1/"), {Name: "bad"}},
		routes: []Route{{ID: "r", Name: "r", Targets: []string{"x"}}, {}}}
	p.targets[0].ID = "ntg_a"
	s := newSvc(t, Config{Store: p})
	if len(s.ListTargets()) != 1 || len(s.ListRoutes()) != 1 {
		t.Fatal(s.ListTargets(), s.ListRoutes())
	}
	if _, err := s.GetTarget("ntg_a"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetTarget("x"); err == nil {
		t.Fatal()
	}
	tg, _ := s.GetTarget("ntg_a")
	tg.Name = "renamed"
	if out, err := s.PutTarget(context.Background(), tg); err != nil || out.Name != "renamed" {
		t.Fatal(err)
	}
	if _, err := s.PutTarget(context.Background(), Target{ID: "unknown", Name: "x", Type: TypeWebhook, Webhook: &Webhook{URL: "http://192.0.2.1"}}); err == nil {
		t.Fatal()
	}
	if _, err := s.PutTarget(context.Background(), Target{}); err == nil {
		t.Fatal()
	}
	if err := s.DeleteTarget(context.Background(), "ntg_a"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTarget(context.Background(), "ntg_a"); err == nil {
		t.Fatal()
	}
	if p.saved != 1 || p.deleted != 1 {
		t.Fatal(p.saved, p.deleted)
	}
	// persister errors propagate
	p.err = errors.New("disk")
	if _, err := s.PutTarget(context.Background(), webhookTarget("http://192.0.2.1")); err == nil {
		t.Fatal()
	}
	if _, err := New(context.Background(), Config{Store: p}); err == nil {
		t.Fatal("load error ignored")
	}
	p.err = nil
	tg2, _ := s.PutTarget(context.Background(), webhookTarget("http://192.0.2.1"))
	r, _ := s.PutRoute(context.Background(), Route{Name: "r2", Targets: []string{tg2.ID}})
	p.err = errors.New("disk")
	if err := s.DeleteTarget(context.Background(), tg2.ID); err == nil {
		t.Fatal()
	}
	if _, err := s.PutRoute(context.Background(), Route{Name: "r3", Targets: []string{tg2.ID}}); err == nil {
		t.Fatal()
	}
	if err := s.DeleteRoute(context.Background(), r.ID); err == nil {
		t.Fatal()
	}
}

func TestLimitsTargetsRoutes(t *testing.T) {
	s := newSvc(t, Config{})
	var id string
	for i := 0; i < MaxTargets; i++ {
		tg, err := s.PutTarget(context.Background(), webhookTarget("http://192.0.2.1"))
		if err != nil {
			t.Fatal(err)
		}
		id = tg.ID
	}
	if _, err := s.PutTarget(context.Background(), webhookTarget("http://192.0.2.1")); err == nil {
		t.Fatal("target limit")
	}
	for i := 0; i < MaxRoutes; i++ {
		if _, err := s.PutRoute(context.Background(), Route{Name: "r", Targets: []string{id}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.PutRoute(context.Background(), Route{Name: "r", Targets: []string{id}}); err == nil {
		t.Fatal("route limit")
	}
}

func TestHistoryRingAndBackoff(t *testing.T) {
	s := newSvc(t, Config{History: 3, BaseBackoff: time.Second, MaxBackoff: 3 * time.Second})
	for i := 0; i < 5; i++ {
		s.record(Delivery{ID: string(rune('a' + i)), TargetID: "t"})
	}
	s.record(Delivery{ID: "e", TargetID: "u", State: StateDelivered}) // update in place
	d := s.Deliveries("", 10)
	if len(d) != 3 || d[0].ID != "e" || d[0].State != StateDelivered || d[2].ID != "c" {
		t.Fatal(d)
	}
	if len(s.Deliveries("u", 10)) != 1 || len(s.Deliveries("", 1)) != 1 {
		t.Fatal()
	}
	for att, want := range map[int]time.Duration{1: time.Second, 2: 2 * time.Second, 3: 3 * time.Second, 70: 3 * time.Second} {
		if got := s.backoff(att); got != want {
			t.Errorf("%d: %v", att, got)
		}
	}
}

func TestProcessDeletedTargetAndTransportError(t *testing.T) {
	s := newSvc(t, Config{})
	d := &Delivery{ID: "d1"}
	s.process(context.Background(), job{delivery: d, target: "gone", ev: ev()})
	if d.State != StateFailed {
		t.Fatal(d)
	}
	// transport error with zero retries
	zero := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()
	tg := webhookTarget(url)
	tg.MaxRetries = &zero
	tg, _ = s.PutTarget(context.Background(), tg)
	d2 := &Delivery{ID: "d2"}
	s.process(context.Background(), job{delivery: d2, target: tg.ID, ev: ev()})
	if d2.State != StateFailed || d2.StatusCode != 0 {
		t.Fatal(d2)
	}
	if !retryable(0, errors.New("dial")) || !retryable(429, errors.New("x")) || retryable(404, errors.New("x")) {
		t.Fatal("retryable")
	}
	if _, err := s.BuildRequest(context.Background(), Target{Type: "x"}, ev()); err == nil {
		t.Fatal()
	}
	if _, err := s.Test(context.Background(), "missing"); err == nil {
		t.Fatal()
	}
}

func TestEnqueueAfterStop(t *testing.T) {
	s := newSvc(t, Config{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = s.Run(ctx)
	if s.enqueue(job{delivery: &Delivery{}}) {
		t.Fatal("enqueue after stop")
	}
}

type failSub struct{}

func (failSub) Subscribe(events.Filter, int) (*events.Subscription, error) {
	return nil, errors.New("full")
}

func TestRunSubscribeFailure(t *testing.T) {
	s := newSvc(t, Config{Sub: failSub{}})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestBuildWebhookBadTemplateAndURL(t *testing.T) {
	s := newSvc(t, Config{})
	if _, err := s.buildWebhook(context.Background(), &Webhook{Method: "POST", URL: "http://192.0.2.1", Template: "{"}, ev()); err == nil {
		t.Fatal()
	}
	if _, err := s.buildWebhook(context.Background(), &Webhook{Method: "BAD METHOD", URL: "http://192.0.2.1"}, ev()); err == nil {
		t.Fatal()
	}
	if _, err := s.buildNtfy(context.Background(), &Ntfy{Server: "http://[::1", Topic: "t"}, ev()); err == nil {
		t.Fatal()
	}
	e := ev()
	e.Data = map[string]any{"c": make(chan int)}
	if _, err := s.buildWebhook(context.Background(), &Webhook{Method: "POST", URL: "http://192.0.2.1"}, e); err == nil {
		t.Fatal("unmarshalable event")
	}
}

func TestHTTPHandlers(t *testing.T) {
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer hook.Close()
	s := newSvc(t, Config{})
	mux := http.NewServeMux()
	s.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	do := func(method, path, body string) (*http.Response, map[string]any) {
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp, m
	}
	resp, m := do("POST", "/api/v1/notifications/targets", `{"name":"h","type":"webhook","enabled":true,"webhook":{"url":"`+hook.URL+`"}}`)
	if resp.StatusCode != 201 {
		t.Fatal(resp.StatusCode, m)
	}
	id := m["id"].(string)
	checks := []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/api/v1/notifications/targets", "", 200},
		{"GET", "/api/v1/notifications/targets/" + id, "", 200},
		{"GET", "/api/v1/notifications/targets/nope", "", 404},
		{"PUT", "/api/v1/notifications/targets/" + id, `{"name":"h2","type":"webhook","enabled":true,"webhook":{"url":"` + hook.URL + `"}}`, 200},
		{"PUT", "/api/v1/notifications/targets/" + id, `{"bogus":1}`, 400},
		{"POST", "/api/v1/notifications/targets", `{"name":"x","type":"bad"}`, 400},
		{"POST", "/api/v1/notifications/targets/" + id + "/test", "", 200},
		{"POST", "/api/v1/notifications/targets/nope/test", "", 404},
		{"POST", "/api/v1/notifications/routes", `{"name":"r","enabled":true,"targets":["` + id + `"]}`, 201},
		{"POST", "/api/v1/notifications/routes", `{"name":"r"}`, 400},
		{"POST", "/api/v1/notifications/routes", `x`, 400},
		{"GET", "/api/v1/notifications/routes", "", 200},
		{"PUT", "/api/v1/notifications/routes/nope", `{"name":"r","targets":["` + id + `"]}`, 404},
		{"DELETE", "/api/v1/notifications/routes/nope", "", 404},
		{"GET", "/api/v1/notifications/deliveries?limit=5&target_id=" + id, "", 200},
		{"GET", "/api/v1/notifications/deliveries?limit=x", "", 400},
		{"DELETE", "/api/v1/notifications/targets/nope", "", 404},
	}
	for _, c := range checks {
		if resp, m := do(c.method, c.path, c.body); resp.StatusCode != c.status {
			t.Errorf("%s %s: %d %v", c.method, c.path, resp.StatusCode, m)
		}
	}
	_, m = do("GET", "/api/v1/notifications/routes", "")
	rid := m["items"].([]any)[0].(map[string]any)["id"].(string)
	if resp, _ := do("PUT", "/api/v1/notifications/routes/"+rid, `{"name":"r2","targets":["`+id+`"]}`); resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	if resp, _ := do("DELETE", "/api/v1/notifications/routes/"+rid, ""); resp.StatusCode != 204 {
		t.Fatal(resp.StatusCode)
	}
	if resp, _ := do("DELETE", "/api/v1/notifications/targets/"+id, ""); resp.StatusCode != 204 {
		t.Fatal(resp.StatusCode)
	}
}
