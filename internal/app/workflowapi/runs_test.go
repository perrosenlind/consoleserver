package workflowapi

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/perrosenlind/consoleserver/internal/app/restx"
	"github.com/perrosenlind/consoleserver/internal/app/workflow"
	"github.com/perrosenlind/consoleserver/internal/contracts"
)

func TestRunsKeysetListing(t *testing.T) {
	e := newEnv(t)
	e.h.d.Runs = e.stores.Runs
	e.createWorkflow(simpleWorkflow("wf-a"))
	e.createWorkflow(slowWorkflow("wf-slow"))
	for range 3 {
		r := e.do("POST", "/api/v1/workflows/wf-a/run", map[string]any{"inputs": map[string]any{"host": "192.0.2.1"}})
		e.expect(r, http.StatusAccepted)
		e.waitRun(r.m(t)["run_id"].(string))
	}
	r := e.do("POST", "/api/v1/workflows/wf-slow/run", nil)
	slowID := r.m(t)["run_id"].(string)
	e.waitStep(slowID, "w", workflow.StepRunning)

	var page contracts.Page[RunSummary]
	e.do("GET", "/api/v1/runs?limit=3", nil).json(t, &page)
	if len(page.Items) != 3 || page.Items[0].ID != slowID || page.NextCursor == "" {
		t.Fatalf("page1 %+v", page)
	}
	seen := map[string]bool{}
	for _, it := range page.Items {
		seen[it.ID] = true
	}
	cur := page.NextCursor
	page = contracts.Page[RunSummary]{}
	e.do("GET", "/api/v1/runs?limit=3&cursor="+cur, nil).json(t, &page)
	if len(page.Items) != 1 || seen[page.Items[0].ID] || page.NextCursor != "" {
		t.Fatalf("page2 %+v", page)
	}
	page = contracts.Page[RunSummary]{}
	e.do("GET", "/api/v1/runs?state=running", nil).json(t, &page)
	if len(page.Items) != 1 || page.Items[0].ID != slowID {
		t.Fatalf("running %+v", page)
	}
	e.do("GET", "/api/v1/runs?state=succeeded&workflow_id=wf-a&limit=2", nil).json(t, &page)
	if len(page.Items) != 2 || page.NextCursor == "" || page.Items[0].State != workflow.RunSucceeded {
		t.Fatalf("succeeded %+v", page)
	}
	e.expect(e.do("GET", "/api/v1/runs?cursor="+restx.EncodeCursor("nobar"), nil), http.StatusBadRequest)
	e.expect(e.do("GET", "/api/v1/runs?cursor="+restx.EncodeCursor("bad|x"), nil), http.StatusBadRequest)
	e.expect(e.do("POST", "/api/v1/runs/"+slowID+"/cancel", nil), http.StatusAccepted)
	e.waitRun(slowID)
	_ = e.db.Close()
	e.expect(e.do("GET", "/api/v1/runs", nil), http.StatusInternalServerError)
}

func TestListSummariesBatches(t *testing.T) {
	ctx := context.Background()
	s := newStores(t, openDB(t, ""), StoreOptions{}).Runs
	n := runPageBatch*2 + 5
	for i := range n {
		st := workflow.RunSucceeded
		if i%2 == 1 {
			st = workflow.RunFailed
		}
		if err := s.SaveRun(ctx, testRun("r"+timeKeyID(i), st, t0.Add(time.Duration(i)*time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	keepFailed := func(r *workflow.Run) bool { return r.Status == workflow.RunFailed }
	total, pages := 0, 0
	var afterT time.Time
	afterID := ""
	for {
		p, err := s.ListSummaries(ctx, "wf", false, keepFailed, afterT, afterID, 20)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, it := range p.Items {
			if it.State != workflow.RunFailed {
				t.Fatalf("filter leaked %s", it.State)
			}
		}
		total += len(p.Items)
		if !p.More {
			break
		}
		last := p.Items[len(p.Items)-1]
		afterT, afterID = last.CreatedAt, last.ID
	}
	if total != n/2 || pages != 3 {
		t.Fatalf("total %d pages %d", total, pages)
	}
	p, _ := s.ListSummaries(ctx, "other", true, nil, time.Time{}, "", 0)
	if len(p.Items) != 0 || p.More {
		t.Fatalf("empty %+v", p)
	}
}

func timeKeyID(i int) string {
	return string(rune('a'+i/26%26)) + string(rune('a'+i%26))
}

func TestReservedWorkflowIDs(t *testing.T) {
	e := newEnv(t)
	for _, id := range []string{"schema", "validate"} {
		e.expect(e.do("POST", "/api/v1/workflows", simpleWorkflow(id)), http.StatusBadRequest)
		if _, err := e.stores.Workflows.Create(context.Background(), &workflow.Definition{ID: id, Name: id}, true); !hasCode(err, contracts.ErrInvalid) {
			t.Fatalf("%s: %v", id, err)
		}
	}
}
