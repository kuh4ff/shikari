package pack

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// NEXT146 K2: ssti ladder queue -- baseline framework signal
// wala engine pehla rung, har engine rung journal, map-order
// random 0.
func TestNext146SSTILadderFrameworkOrder(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello jinja2 template page, no evaluation here")
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/t", URL: srv.URL + "/t", Params: []string{"name"}},
	}}
	var rungs []core.LadderRecord
	opts := core.RunOptions{OnLadder: func(rec core.LadderRecord) { rungs = append(rungs, rec) }}
	cands, _, _ := RunSSTIDeepOpts(c, inv, scope, true, opts)
	if len(cands) != 0 {
		t.Fatalf("clean lab me candidate: %+v", cands)
	}
	if len(rungs) == 0 || rungs[0].Class != "ssti" {
		t.Fatalf("ssti ladder rung gayab: %+v", rungs)
	}
	if !strings.Contains(rungs[0].Reason, "framework") {
		t.Fatalf("pehla rung framework signal se nahi: %+v", rungs[0])
	}
	for _, r := range rungs {
		if r.Runner != "ssti-deep" || r.Outcome == "" {
			t.Fatalf("rung adhura: %+v", r)
		}
	}
}

// NEXT146 K2: payload-probe H13 cell fold gin-ti pin --
// folded cell gin-ti distinct endpoint+header ke barabar,
// candidate cell H13 candidate ke saath.
func TestNext146PayloadProbeH13CellFoldPin(t *testing.T) {
	vendor := fixtureVendor(t)
	srv := vulnServer()
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/cache", URL: srv.URL + "/cache"},
	}}
	var cells []core.CellRecord
	opts := core.RunOptions{OnCell: func(rec core.CellRecord) { cells = append(cells, rec) }}
	cands, _, _ := RunPayloadProbeOpts(c, inv, scope, vendor, true, opts)
	var h13 []core.CellRecord
	distinct := map[string]bool{}
	candidateCells := 0
	for _, cell := range cells {
		if cell.Class != "payload-probe" {
			continue
		}
		h13 = append(h13, cell)
		key := cell.Endpoint + "|" + cell.Param
		if distinct[key] {
			t.Fatalf("fold gin-ti pin toota, duplicate cell %s", key)
		}
		distinct[key] = true
		if cell.Method != "h13-cache-header" || cell.Runner != "payload-probe" || cell.ParamKind != "header" {
			t.Fatalf("cell shape galat: %+v", cell)
		}
		if cell.Verdict == core.CellCandidate {
			candidateCells++
		}
		if cell.Verdict == core.CellProvenClean && !cell.ControlOK {
			t.Fatalf("control bina proven-clean: %+v", cell)
		}
	}
	if len(h13) == 0 || len(h13) != len(distinct) {
		t.Fatalf("fold gin-ti pin: cells=%d distinct=%d", len(h13), len(distinct))
	}
	h13Cands := 0
	for _, cd := range cands {
		if cd.Module == "h13_payload" {
			h13Cands++
		}
	}
	if h13Cands > 0 && candidateCells == 0 {
		t.Fatalf("H13 candidate %d par candidate cell 0", h13Cands)
	}
}

// NEXT146 K2 + gate: smuggling bina approve ran 0, ek
// not-tested cell approve-gate wajah ke saath, fold pin 1.
func TestNext146SmugglingCellApproveGate(t *testing.T) {
	var cells []core.CellRecord
	opts := core.RunOptions{OnCell: func(rec core.CellRecord) { cells = append(cells, rec) }}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	cands, res, skips := RunSmugglingDeepOpts("http://127.0.0.1:1/", scope, false, opts)
	if len(cands) != 0 || res.Verdict != "refused" || res.Probes != 0 || len(skips) == 0 {
		t.Fatalf("bina approve chala: cands=%d res=%+v skips=%v", len(cands), res, skips)
	}
	if len(cells) != 1 {
		t.Fatalf("fold gin-ti pin: cells=%d want 1", len(cells))
	}
	cell := cells[0]
	if cell.Class != "smuggling" || cell.Verdict != core.CellNotTested || cell.Probes != 0 ||
		!strings.Contains(cell.Reason, "approve-gate") {
		t.Fatalf("smuggling cell galat: %+v", cell)
	}
}
