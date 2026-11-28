package updatewire

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/update"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

type resp struct {
	status int
	body   string
}

// seq answers key with the given responses in order, repeating the last one. Route setting and
// the counter are locked: the server goroutine may still serve an earlier request.
func (f *fakeAgent) seq(key string, rs ...resp) {
	var mu sync.Mutex
	i := 0
	f.mu.Lock()
	defer f.mu.Unlock()
	f.resp[key] = func(w http.ResponseWriter) {
		mu.Lock()
		r := rs[min(i, len(rs)-1)]
		i++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(r.status)
		_, _ = w.Write([]byte(r.body))
	}
}

func (f *fakeAgent) requests(method, path string) []agentReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []agentReq
	for _, r := range f.reqs {
		if r.Method == method && r.Path == path {
			out = append(out, r)
		}
	}
	return out
}

const upgradableBody = `{"items":[{"name":"openssl","suite":"stable-security","candidate":"3.0.16-1","current":"3.0.15-1","arch":"arm64","security":true},
 {"name":"libssl3","candidate":"3.0.16-1","current":"3.0.15-1"},{"name":"curl","candidate":"8.1","current":"8.0"}],"refreshed":false,"truncated":false}`

func TestAgentPackagesUpgradable(t *testing.T) {
	f := newFakeAgent(t)
	p := AgentPackages{Agent: f.agent}
	ctx := context.Background()
	f.on("GET "+PathPackages, 200, upgradableBody)
	ps, err := p.Upgradable(ctx)
	if err != nil || len(ps) != 3 || ps[0].Name != "openssl" || !ps[0].Security || ps[0].Suite != "stable-security" || ps[0].Arch != "arm64" {
		t.Fatal(ps, err)
	}
	if r := f.last(); r.Path != "/agent/v1/system/packages/upgradable" || r.Query != "" {
		t.Fatalf("no refresh unless asked: %+v", r)
	}
	if _, err := p.RefreshUpgradable(ctx); err != nil || f.last().Query != "refresh=1" {
		t.Fatal(err, f.last())
	}
	// Refresh refused while dpkg/apt is locked.
	f.on("GET "+PathPackages, 409, `{"error":{"code":"conflict","message":"dpkg lock held"}}`)
	if _, err := p.RefreshUpgradable(ctx); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}
	cases := []struct {
		body string
		n    int
		code contracts.ErrorCode
	}{
		{`[{"name":"a"}]`, 1, ""}, // bare array (packages/updates alias)
		{`{"items":null}`, 0, ""},
		{`null`, 0, ""},
		{`[1]`, 0, contracts.ErrInternal},
		{`{"items":1}`, 0, contracts.ErrInternal},
	}
	for _, c := range cases {
		f.on("GET "+PathPackages, 200, c.body)
		ps, err := p.Upgradable(ctx)
		if code(err) != c.code || (err == nil && (ps == nil || len(ps) != c.n)) {
			t.Errorf("%s: %v %v", c.body, ps, err)
		}
	}
	many := make([]update.Package, MaxPackages+5)
	for i := range many {
		many[i].Name = "p"
	}
	b, _ := json.Marshal(map[string]any{"items": many})
	f.on("GET "+PathPackages, 200, string(b))
	if ps, err = p.Upgradable(ctx); err != nil || len(ps) != MaxPackages {
		t.Fatal(len(ps), err)
	}
	f.on("GET "+PathPackages, 503, `{"error":{"code":"unavailable","message":"no network"}}`)
	if _, err = p.Upgradable(ctx); code(err) != contracts.ErrUnavailable {
		t.Fatal(err)
	}
}

func TestAgentPackagesUpgradeJob(t *testing.T) {
	f := newFakeAgent(t)
	p := AgentPackages{Agent: f.agent, Poll: time.Millisecond}
	ctx := context.Background()
	// Before: three upgradable; after: only curl left.
	f.seq("GET "+PathPackages, resp{200, upgradableBody}, resp{200, `{"items":[{"name":"curl","candidate":"8.1","current":"8.0"}]}`})
	f.on("POST "+PathPackageUpgrade, 202, `{"operation_id":"j1","job":{"id":"j1","kind":"packages.upgrade","state":"running"}}`)
	long := strings.Repeat("y", MaxUpgradeLog+10)
	f.seq("GET "+PathJobs+"j1",
		resp{503, `{"error":{"code":"unavailable","message":"agent restarting"}}`}, // transient: keep polling
		resp{200, `{"id":"j1","state":"running","progress":"unpacking"}`},
		resp{200, `{"id":"j1","state":"succeeded","result":{"reboot_required":true,"reboot_packages":["libssl3"]},"output":"` + long + `"}`})
	res, err := p.Upgrade(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.RebootRequired || !slices.Equal(res.RebootPackages, []string{"libssl3"}) || len(res.Log) != MaxUpgradeLog ||
		!slices.Equal(res.Upgraded, []string{"openssl", "libssl3"}) {
		t.Fatalf("%+v", res)
	}
	post := f.requests("POST", PathPackageUpgrade)
	if len(post) != 1 || post[0].Body["confirm"] != true {
		t.Fatal("confirm must be sent", post)
	}
	if pk, ok := post[0].Body["packages"].([]any); !ok || len(pk) != 0 {
		t.Fatal("empty package list must be sent as []", post[0].Body)
	}
	if n := len(f.requests("GET", PathJobs+"j1")); n != 3 {
		t.Fatalf("polls = %d", n)
	}

	// Explicit packages; the list fails afterwards: fall back to the requested names.
	f.seq("GET "+PathPackages, resp{200, upgradableBody}, resp{500, `boom`})
	f.on("POST "+PathPackageUpgrade, 202, `{"operation_id":"j2","job":{"id":"j2","state":"succeeded","result":{"reboot_required":false}}}`)
	if res, err = p.Upgrade(ctx, []string{"openssl"}); err != nil || !slices.Equal(res.Upgraded, []string{"openssl"}) || res.RebootRequired {
		t.Fatal(res, err)
	}
	// Explicit packages with both lists: limited to the requested ones.
	f.seq("GET "+PathPackages, resp{200, upgradableBody}, resp{200, `{"items":[]}`})
	if res, err = p.Upgrade(ctx, []string{"curl"}); err != nil || !slices.Equal(res.Upgraded, []string{"curl"}) {
		t.Fatal(res, err)
	}
	// Nothing changed: empty, never nil.
	f.on("GET "+PathPackages, 200, upgradableBody)
	if res, err = p.Upgrade(ctx, nil); err != nil || res.Upgraded == nil || len(res.Upgraded) != 0 {
		t.Fatal(res, err)
	}
}

func TestAgentPackagesUpgradeErrors(t *testing.T) {
	f := newFakeAgent(t)
	p := AgentPackages{Agent: f.agent, Poll: time.Millisecond}
	ctx := context.Background()
	f.on("GET "+PathPackages, 200, `{"items":[]}`)

	// 409 at start: dpkg lock / maintenance flag / another job.
	f.on("POST "+PathPackageUpgrade, 409, `{"error":{"code":"conflict","message":"dpkg lock held: /var/lib/dpkg/lock-frontend"}}`)
	if _, err := p.Upgrade(ctx, nil); code(err) != contracts.ErrConflict || !strings.Contains(err.Error(), "dpkg lock") {
		t.Fatal(err)
	}
	f.on("POST "+PathPackageUpgrade, 409, ``) // no envelope: status mapping
	if _, err := p.Upgrade(ctx, nil); code(err) != contracts.ErrConflict {
		t.Fatal(err)
	}

	start := `{"operation_id":"j","job":{"id":"j","state":"running"}}`
	f.on("POST "+PathPackageUpgrade, 202, start)
	jobs := []struct {
		name, job string
		code      contracts.ErrorCode
		msg       string
	}{
		{"lock in apt", `{"id":"j","state":"failed","error":{"code":"conflict","message":"Could not get lock"},"output":"E: Could not get lock"}`, contracts.ErrConflict, "Could not get lock"},
		{"failed", `{"id":"j","state":"failed","error":{"code":"internal","message":"exit status 100"}}`, contracts.ErrInternal, "exit status 100"},
		{"failed no error", `{"id":"j","state":"failed"}`, contracts.ErrInternal, "ended failed"},
		{"canceled", `{"id":"j","state":"canceled","error":{"code":"unavailable","message":"deadline"}}`, contracts.ErrUnavailable, "canceled: deadline"},
		{"canceled bare", `{"id":"j","state":"canceled"}`, contracts.ErrUnavailable, "was canceled"},
		{"bad result", `{"id":"j","state":"succeeded","result":"x"}`, contracts.ErrInternal, "decode upgrade result"},
	}
	for _, c := range jobs {
		f.on("GET "+PathJobs+"j", 200, c.job)
		res, err := p.Upgrade(ctx, nil)
		if code(err) != c.code || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s: %v", c.name, err)
		}
		if c.name == "lock in apt" && !strings.Contains(res.Log, "Could not get lock") {
			t.Errorf("log not kept: %+v", res)
		}
	}
	// The job vanished (404) is final.
	f.on("GET "+PathJobs+"j", 404, `{"error":{"code":"not_found","message":"no such job"}}`)
	if _, err := p.Upgrade(ctx, nil); code(err) != contracts.ErrNotFound {
		t.Fatal(err)
	}
	// Bounded: a job that never finishes.
	f.on("GET "+PathJobs+"j", 200, `{"id":"j","state":"running"}`)
	p.Timeout = 50 * time.Millisecond
	begin := time.Now()
	if _, err := p.Upgrade(ctx, nil); code(err) != contracts.ErrUnavailable || !strings.Contains(err.Error(), "did not finish") || time.Since(begin) > 5*time.Second {
		t.Fatal(err)
	}
	// No job id at all.
	p.Timeout = 0
	f.on("POST "+PathPackageUpgrade, 202, `{"job":{"state":"running"}}`)
	if _, err := p.Upgrade(ctx, nil); code(err) != contracts.ErrInternal {
		t.Fatal(err)
	}
	// Default poll interval and timeout are applied.
	f.on("POST "+PathPackageUpgrade, 202, `{"job":{"id":"k","state":"succeeded"}}`)
	if _, err := (AgentPackages{Agent: f.agent}).Upgrade(ctx, nil); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradedNamesAndHelpers(t *testing.T) {
	before := []update.Package{{Name: "a", Candidate: "2"}, {Name: "b", Candidate: "2"}, {Name: "c", Candidate: "2"}}
	after := []update.Package{{Name: "b", Candidate: "2"}, {Name: "c", Candidate: "3"}} // c: newer candidate appeared
	if got := upgradedNames(before, after, nil); !slices.Equal(got, []string{"a", "c"}) {
		t.Fatal(got)
	}
	if got := upgradedNames(before, after, []string{"a", "b"}); !slices.Equal(got, []string{"a"}) {
		t.Fatal(got)
	}
	if got := capList(make([]string, MaxPackages+1)); len(got) != MaxPackages {
		t.Fatal(len(got))
	}
	if tail("abc") != "abc" {
		t.Fatal("tail")
	}
}

// TestOSUpgradeThroughService runs the update service's OS upgrade job over the agent contract.
func TestOSUpgradeThroughService(t *testing.T) {
	f := newFakeAgent(t)
	f.on("GET "+PathPackages, 200, upgradableBody)
	f.on("POST "+PathPackageUpgrade, 409, `{"error":{"code":"conflict","message":"installer maintenance flag is live"}}`)
	svc, _, err := NewUpdate(UpdateDeps{StateDir: t.TempDir(), AgentURL: f.srv.URL, AgentHTTP: f.srv.Client(), Backup: &fakeExporter{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if ps, err := svc.OSUpgradableRefresh(ctx, true); err != nil || len(ps) != 3 || f.last().Query != "refresh=1" {
		t.Fatal(ps, err)
	}
	j, err := svc.OSUpgrade(ctx, update.OSUpgradeOptions{Confirm: true, Packages: []string{"openssl"}})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		got, _ := svc.Job(j.ID)
		if got.Done() {
			if got.State != update.StateFailed || !strings.Contains(got.Error, "maintenance flag") {
				t.Fatalf("job = %+v", got)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("job did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
	svc.Wait()
}
