package main

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/planner"
	h05 "shikari/modules/h05_flow"
)

// NEXT163 pul: h05 transition observation -> business-logic
// cell -> planner logic hypothesis tally (param fallback ke
// saath). Fake clean/candidate 0, falsify 0.
func TestNext163LogicCellPul(t *testing.T) {
	obs := []h05.TraceObservation{
		{Flow: "escrow", From: "created", To: "funded",
			URL: "https://example.test/api/deals/fund", Legal: true, Count: 2},
		{Flow: "escrow", From: "funded", To: "released",
			URL: "https://example.test/api/deals/release", Legal: false, Count: 1},
		// Duplicate observation: distinct cell ek hi bane.
		{Flow: "escrow", From: "funded", To: "released",
			URL: "https://example.test/api/deals/release", Legal: false, Count: 3},
		{Flow: "escrow", From: "x", To: "y", URL: "", Legal: false, Count: 1},
	}
	cells := logicCellsFor(obs)
	if len(cells) != 2 {
		t.Fatalf("want 2 distinct cells, got %d: %+v", len(cells), cells)
	}
	for _, c := range cells {
		if ok, why := core.ValidCellRecord(c); !ok {
			t.Fatalf("invalid cell %s: %+v", why, c)
		}
		if c.Class != "business-logic" || c.Verdict != core.CellNotTested || c.Probes != 0 {
			t.Fatalf("cell honesty broken: %+v", c)
		}
		if !strings.Contains(c.Reason, "core/flow R3") {
			t.Fatalf("named next step missing: %q", c.Reason)
		}
	}
	var emitted []core.CellRecord
	if n := emitLogicCells(obs, func(c core.CellRecord) { emitted = append(emitted, c) }); n != 2 || len(emitted) != 2 {
		t.Fatalf("emit want 2, got n=%d emitted=%d", n, len(emitted))
	}
	if n := emitLogicCells(obs, nil); n != 0 {
		t.Fatalf("nil sink want 0, got %d", n)
	}
	if got := cellClassFamily("business-logic"); got != planner.ClassLogic {
		t.Fatalf("family want %q got %q", planner.ClassLogic, got)
	}

	// Param-wali logic hypothesis (amount) ko endpoint-level
	// cell ka saboot mile; still-open, falsified 0, gap hisaab
	// CloseReason me dikhe, "producer named baki" na aaye.
	hyps := []planner.Hypothesis{{
		ID: "hyp-next163", Endpoint: "POST /api/deals/release",
		Class: planner.ClassLogic, Param: "amount",
		PayoffRank: planner.PayoffLogic, Engine: planner.EngineR3,
		Status: planner.StatusOpen,
	}}
	falsified, open := closeHypothesesFromCells(hyps, cells)
	if falsified != 0 || open != 1 {
		t.Fatalf("want falsified 0 open 1, got %d/%d", falsified, open)
	}
	if hyps[0].Status != planner.StatusOpen {
		t.Fatalf("hypothesis must stay open, got %q", hyps[0].Status)
	}
	if !strings.Contains(hyps[0].CloseReason, "business-logic cells") ||
		!strings.Contains(hyps[0].CloseReason, "gap 1") ||
		strings.Contains(hyps[0].CloseReason, "producer named baki") {
		t.Fatalf("close reason me asal hisaab nahi: %q", hyps[0].CloseReason)
	}
	// Benign control: bina cell ke gap 0 hisaab aaye, jhootha
	// saboot na bane.
	hyps2 := []planner.Hypothesis{{
		ID: "hyp-next163-b", Endpoint: "POST /api/deals/release",
		Class: planner.ClassLogic, Param: "amount",
		PayoffRank: planner.PayoffLogic, Engine: planner.EngineR3,
		Status: planner.StatusOpen,
	}}
	if f, o := closeHypothesesFromCells(hyps2, nil); f != 0 || o != 1 ||
		!strings.Contains(hyps2[0].CloseReason, "gap 0") {
		t.Fatalf("no-cell control broken: f=%d o=%d reason=%q", f, o, hyps2[0].CloseReason)
	}
}
