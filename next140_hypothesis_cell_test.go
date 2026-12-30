package main

// NEXT140(a): hypothesis consumer badle bina sqli+xss cell
// falsification -- clean dono = falsified, ek degraded =
// still-open gap, candidate = still-open, header cell query
// hypothesis ko falsify nahi karta (named seema).

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/planner"
	"shikari/discovery"
)

func next140Hyps() []planner.Hypothesis {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/search", URL: "http://127.0.0.1/search", Params: []string{"q"}},
	}}
	return generateDefaultHypotheses(inv)
}

func next140Cell(class, runner, method, verdict string) core.CellRecord {
	rec := core.CellRecord{
		Endpoint: "http://127.0.0.1/search", Param: "q", ParamKind: "query",
		Class: class, Method: method, Runner: runner, Verdict: verdict,
		Probes: 10, ControlOK: true, ControlStatus: 200,
	}
	switch verdict {
	case core.CellProvenClean:
		rec.Signal = "methods " + method + " completed against answering benign control; no signal fired"
	case core.CellCandidate:
		rec.Signal = "signal fired"
	case core.CellDegraded:
		rec.Reason = "incomplete: boolean transport; partial coverage is not proven-clean"
	case core.CellNotTested:
		rec.Reason = "budget-cap: cap reached before this point was probed"
	}
	return rec
}

func next140InjectionHyp(t *testing.T, hyps []planner.Hypothesis) planner.Hypothesis {
	t.Helper()
	for _, h := range hyps {
		if h.Class == planner.ClassInjection && h.Param == "q" {
			return h
		}
	}
	t.Fatalf("injection hypothesis q gayab: %+v", hyps)
	return planner.Hypothesis{}
}

func TestNext140HypothesisFalsifiedWithSQLIXSSCells(t *testing.T) {
	hyps := next140Hyps()
	cells := []core.CellRecord{
		next140Cell("sqli", "sqli-deep", "error+boolean+boolean-like+union+time", core.CellProvenClean),
		next140Cell("xss", "xss-deep", "reflect", core.CellProvenClean),
	}
	falsified, _ := closeHypothesesFromCells(hyps, cells)
	if falsified != 1 {
		t.Fatalf("sqli+xss clean par falsified=%d want 1", falsified)
	}
	h := next140InjectionHyp(t, hyps)
	if h.Status != planner.StatusFalsified || !strings.Contains(h.CloseReason, "2 owned cell") {
		t.Fatalf("falsified wajah cell gin-ti se reconcile nahi: %+v", h)
	}
}

func TestNext140HypothesisStillOpenOnSQLIDegraded(t *testing.T) {
	// Ek degraded = still-open gap, falsified nahi.
	hyps := next140Hyps()
	cells := []core.CellRecord{
		next140Cell("sqli", "sqli-deep", "error", core.CellDegraded),
		next140Cell("xss", "xss-deep", "reflect", core.CellProvenClean),
	}
	falsified, open := closeHypothesesFromCells(hyps, cells)
	if falsified != 0 || open == 0 {
		t.Fatalf("degraded par falsified=%d open=%d, want 0/>0", falsified, open)
	}
	h := next140InjectionHyp(t, hyps)
	if h.Status != planner.StatusOpen || !strings.Contains(h.CloseReason, "still-open") ||
		!strings.Contains(h.CloseReason, "not-tested/degraded") {
		t.Fatalf("still-open gap wajah named nahi: %+v", h)
	}
	// Candidate = still-open, confirmed kabhi nahi.
	hyps = next140Hyps()
	cells = []core.CellRecord{
		next140Cell("sqli", "sqli-deep", "error+boolean+boolean-like+union+time", core.CellProvenClean),
		next140Cell("xss", "xss-deep", "reflect+reflected", core.CellCandidate),
	}
	falsified, _ = closeHypothesesFromCells(hyps, cells)
	if falsified != 0 {
		t.Fatalf("candidate par falsified=%d", falsified)
	}
	h = next140InjectionHyp(t, hyps)
	if h.Status != planner.StatusOpen || !strings.Contains(h.CloseReason, "candidate") {
		t.Fatalf("candidate still-open wajah named nahi: %+v", h)
	}
}

func TestNext140HeaderCellDoesNotFalsifyQueryHypothesis(t *testing.T) {
	hyps := next140Hyps()
	header := next140Cell("sqli", "sqli-deep", "error+boolean+time", core.CellProvenClean)
	header.Param = "header:User-Agent"
	header.ParamKind = "header"
	falsified, _ := closeHypothesesFromCells(hyps, []core.CellRecord{header})
	if falsified != 0 {
		t.Fatalf("header cell ne query hypothesis falsify kar di (seema tooti): falsified=%d", falsified)
	}
	h := next140InjectionHyp(t, hyps)
	if h.Status != planner.StatusOpen || !strings.Contains(h.CloseReason, "still-open") {
		t.Fatalf("header-only par hypothesis still-open nahi: %+v", h)
	}
}
