package pack

// NEXT124 lab proof: wired deep runners emit counted cells
// against a localhost twin -- clean points proven-clean with
// control, seeded SSI candidate, cancelled run not-tested
// with reason, dead baseline degraded (never clean). Ledger
// sum judta hai, khaali wajah 0. Seeded lab proof only;
// confirmed real 0, payable 0 alag hisaab hai.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

type cellCollector struct {
	mu    sync.Mutex
	cells []core.CellRecord
}

func (c *cellCollector) sink(rec core.CellRecord) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cells = append(c.cells, rec)
}

func cellTwin(t *testing.T) (*httptest.Server, *core.Scope, discovery.Inventory) {
	t.Helper()
	mux := http.NewServeMux()
	// Clean point: reflects nothing dangerous, stable body.
	mux.HandleFunc("/clean", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("clean search results page"))
	})
	// Seeded SSI: echo directive evaluated to a date value,
	// literal directive absent.
	mux.HandleFunc("/ssi", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if strings.Contains(q, "<!--#echo") {
			_, _ = w.Write([]byte("today is Monday, 28-Dec-2026 21:00:00 IST"))
			return
		}
		_, _ = w.Write([]byte("ssi page"))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 1000}
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/clean", URL: srv.URL + "/clean",
			Params: []string{"q", "url"}},
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/ssi", URL: srv.URL + "/ssi",
			Params: []string{"q"}},
	}}
	return srv, scope, inv
}

func TestCell124RunnersEmitCountedCells(t *testing.T) {
	_, scope, inv := cellTwin(t)
	c := core.NewClient(scope)
	col := &cellCollector{}
	opts := core.RunOptions{OnCell: col.sink}

	RunSSIDeepOpts(c, inv, scope, true, opts)
	RunCRLFDeepOpts(c, inv, scope, true, opts)
	RunLDAPDeepOpts(c, inv, scope, true, opts)
	RunNoSQLDeepOpts(c, inv, scope, true, opts)
	RunXPathDeepOpts(c, inv, scope, true, opts)
	RunSSTIDeepOpts(c, inv, scope, true, opts)
	RunHPPDeepOpts(c, inv, scope, true, opts)
	RunOpenRedirectDeepOpts(c, inv, scope, true, opts)
	RunSSRFDeepOpts(c, inv, scope, true, opts)

	if len(col.cells) == 0 {
		t.Fatal("no cells emitted by any wired runner")
	}
	if err := core.AssertCellAccounting(col.cells); err != nil {
		t.Fatalf("cell accounting assert: %v", err)
	}
	sum := core.SummarizeCells(col.cells)
	if sum.Total != sum.Candidate+sum.ProvenClean+sum.NotTested+sum.Degraded {
		t.Fatalf("sum nahi judta: %+v", sum)
	}
	if sum.EmptyReason != 0 {
		t.Fatalf("empty-reason cells: %d", sum.EmptyReason)
	}
	// Har wired runner ka kam se kam ek proven-clean cell
	// (clean twin point, control-backed).
	cleanByRunner := map[string]int{}
	candidateSSI := 0
	for _, cell := range core.FoldCells(col.cells) {
		if cell.Verdict == core.CellProvenClean {
			if !cell.ControlOK || cell.Probes <= 0 {
				t.Fatalf("proven-clean bina control/probes: %+v", cell)
			}
			cleanByRunner[cell.Runner]++
		}
		if cell.Runner == "ssi-deep" && cell.Verdict == core.CellCandidate &&
			strings.Contains(cell.Endpoint, "/ssi") {
			candidateSSI++
			if cell.Signal == "" {
				t.Fatalf("candidate bina signal: %+v", cell)
			}
		}
	}
	for _, runner := range []string{"ssi-deep", "crlf-deep", "ldap-deep", "nosql-deep",
		"xpath-deep", "ssti-deep", "hpp-deep", "openredirect-deep", "ssrf-deep"} {
		if cleanByRunner[runner] == 0 {
			t.Fatalf("%s: ek bhi proven-clean cell nahi (cleanByRunner=%v, sum=%+v)", runner, cleanByRunner, sum)
		}
	}
	if candidateSSI != 1 {
		t.Fatalf("seeded SSI candidate cells = %d, want 1 (sum=%+v)", candidateSSI, sum)
	}
	t.Logf("cells distinct=%d proven-clean=%d candidate=%d not-tested=%d degraded=%d probes=%d",
		sum.Total, sum.ProvenClean, sum.Candidate, sum.NotTested, sum.Degraded, sum.Probes)
}

// Pre-cancelled: har owned point not-tested, wajah named,
// ek bhi proven-clean jhooth nahi.
func TestCell124CancelledRunNotTestedCells(t *testing.T) {
	_, scope, inv := cellTwin(t)
	c := core.NewClient(scope)
	col := &cellCollector{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	opts := core.RunOptions{Ctx: ctx, OnCell: col.sink}
	RunSSIDeepOpts(c, inv, scope, true, opts)
	RunCRLFDeepOpts(c, inv, scope, true, opts)
	sum := core.SummarizeCells(col.cells)
	if sum.Total == 0 || sum.ProvenClean != 0 || sum.Candidate != 0 {
		t.Fatalf("cancelled run cells galat: %+v", sum)
	}
	if sum.NotTested != sum.Total || sum.EmptyReason != 0 {
		t.Fatalf("cancelled cells not-tested+reason hone chahiye: %+v reasons=%v", sum, sum.Reasons)
	}
}

// Dead baseline: degraded, kabhi proven-clean nahi.
func TestCell124DeadBaselineDegradedCell(t *testing.T) {
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 1000}
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/dead", URL: "http://127.0.0.1:1/dead",
			Params: []string{"q"}},
	}}
	c := core.NewClient(scope)
	col := &cellCollector{}
	RunSSIDeepOpts(c, inv, scope, true, core.RunOptions{OnCell: col.sink})
	sum := core.SummarizeCells(col.cells)
	if sum.Total != 1 || sum.Degraded != 1 || sum.ProvenClean != 0 {
		t.Fatalf("dead baseline cell galat: %+v cells=%+v", sum, col.cells)
	}
	if !strings.Contains(col.cells[0].Reason, "baseline") {
		t.Fatalf("degraded wajah baseline named nahi: %q", col.cells[0].Reason)
	}
}
