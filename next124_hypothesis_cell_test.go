package main

// NEXT124: hypothesis loop default (design 1 ka pehla sach
// hissa) + cell bundle gate. Rank wajah, secret-param spray 0,
// falsified sirf jab saare owned cell clean, candidate confirm
// nahi karta.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/planner"
	"shikari/discovery"
)

func TestNext124DefaultHypothesesRanked(t *testing.T) {
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: "http://127.0.0.1/", Params: []string{"q"}},
		{Method: "GET", Path: "/api/orders", URL: "http://127.0.0.1/api/orders",
			Params: []string{"order_id", "api_key", "next"}},
		{Method: "POST", Path: "/api/pay", URL: "http://127.0.0.1/api/pay",
			JSONFields: []string{"amount"}},
	}}
	hyps := generateDefaultHypotheses(inv)
	if len(hyps) == 0 {
		t.Fatal("default hypotheses 0 -- planner driver seat par nahi")
	}
	// Authz (object-id) sabse pehle, homepage injection baad me.
	if hyps[0].Class != planner.ClassAuthz || hyps[0].Param != "order_id" {
		t.Fatalf("pehli hypothesis authz/order_id honi chahiye, mili %+v", hyps[0])
	}
	for _, h := range hyps {
		if h.Param == "api_key" {
			t.Fatalf("secret param par hypothesis bani (spray): %+v", h)
		}
		if h.Claim == "" || h.Falsification == "" || !strings.Contains(h.Claim, "rank wajah") {
			t.Fatalf("hypothesis bina claim/falsification/rank-wajah: %+v", h)
		}
		if h.Status != planner.StatusOpen {
			t.Fatalf("nayi hypothesis open honi chahiye: %+v", h)
		}
	}
	// Deterministic: dobara generate, wahi kram.
	again := generateDefaultHypotheses(inv)
	if len(again) != len(hyps) {
		t.Fatalf("determinism: %d vs %d", len(again), len(hyps))
	}
	for i := range hyps {
		if hyps[i].ID != again[i].ID {
			t.Fatalf("determinism kram badla %d: %s vs %s", i, hyps[i].ID, again[i].ID)
		}
	}
}

func TestNext124CloseHypothesesFromCells(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/search", URL: "http://127.0.0.1/search", Params: []string{"q"}},
		{Method: "GET", Path: "/api/orders", URL: "http://127.0.0.1/api/orders", Params: []string{"order_id"}},
	}}
	hyps := generateDefaultHypotheses(inv)
	clean := core.CellRecord{
		Endpoint: "http://127.0.0.1/search", Param: "q", ParamKind: "query",
		Class: "ssi", Method: "echo-directive", Runner: "ssi-deep",
		Verdict: core.CellProvenClean, Probes: 4, ControlOK: true, ControlStatus: 200,
		Signal: "no signal",
	}
	// Ek clean + ek not-tested owned cell: falsify NAHI hoga.
	gap := core.CellRecord{
		Endpoint: "http://127.0.0.1/search", Param: "q", ParamKind: "query",
		Class: "ldap", Method: "none-attempted", Runner: "ldap-deep",
		Verdict: core.CellNotTested, Reason: "budget-cap",
	}
	falsified, open := closeHypothesesFromCells(hyps, []core.CellRecord{clean, gap})
	if falsified != 0 {
		t.Fatalf("partial coverage par falsified=%d, want 0", falsified)
	}
	if open == 0 {
		t.Fatal("still-open 0 -- hisaab gayab")
	}
	// Saare owned cell clean: falsified. Authz ab bhi open named.
	hyps = generateDefaultHypotheses(inv)
	falsified, _ = closeHypothesesFromCells(hyps, []core.CellRecord{clean})
	if falsified != 1 {
		t.Fatalf("all-clean par falsified=%d, want 1", falsified)
	}
	for _, h := range hyps {
		if h.Class == planner.ClassAuthz && h.Status != planner.StatusOpen {
			t.Fatalf("authz bina cell evidence band ho gayi: %+v", h)
		}
		if h.Class == planner.ClassAuthz && !strings.Contains(h.CloseReason, "still-open") {
			t.Fatalf("authz still-open wajah named nahi: %+v", h)
		}
	}
	// Candidate confirm nahi karta.
	hyps = generateDefaultHypotheses(inv)
	cand := clean
	cand.Verdict = core.CellCandidate
	cand.Signal = "echo evaluated"
	falsified, _ = closeHypothesesFromCells(hyps, []core.CellRecord{cand})
	if falsified != 0 {
		t.Fatalf("candidate par falsified=%d", falsified)
	}
	for _, h := range hyps {
		if h.Class == planner.ClassInjection && h.Status == planner.StatusConfirmed {
			t.Fatalf("candidate ne hypothesis confirm kar di: %+v", h)
		}
	}
}

func TestNext124CellBundleGate(t *testing.T) {
	dir := t.TempDir()
	// Absent ledger: named gap, gate pass (purana bundle valid).
	m := &bundleModel{Cells: loadCellBundle(dir)}
	if err := assertCellBundle(m); err != nil {
		t.Fatalf("absent ledger gate fail: %v", err)
	}
	if !strings.Contains(cellSectionMD(m), "not-tested") {
		t.Fatal("absent ledger section me named gap nahi")
	}
	// Present honest ledger: section hisaab + gate pass.
	rec := core.CellRecord{
		Endpoint: "http://127.0.0.1/search", Param: "q", ParamKind: "query",
		Class: "ssi", Method: "echo-directive", Runner: "ssi-deep",
		Verdict: core.CellProvenClean, Probes: 4, ControlOK: true, ControlStatus: 200,
		Signal: "no signal",
	}
	if _, err := core.AppendCellRecords(dir, []core.CellRecord{rec}); err != nil {
		t.Fatal(err)
	}
	m = &bundleModel{Cells: loadCellBundle(dir)}
	if err := assertCellBundle(m); err != nil {
		t.Fatalf("honest ledger gate fail: %v", err)
	}
	if !strings.Contains(cellSectionMD(m), "1 proven-clean") {
		t.Fatalf("section hisaab galat:\n%s", cellSectionMD(m))
	}
	// Tampered ledger: chain break gate fail.
	path := filepath.Join(dir, "cells.jsonl")
	data, _ := os.ReadFile(path)
	data = []byte(strings.Replace(string(data), "proven-clean", "candidate", 1))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	m = &bundleModel{Cells: loadCellBundle(dir)}
	if err := assertCellBundle(m); err == nil {
		t.Fatal("tampered cells.jsonl gate pass ho gaya")
	}
}
