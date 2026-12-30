package main

// NEXT213 regression: budget.jsonl ki pehli row NEXT166
// planner-module-order hoti hai (plan nahi). v0.163.0 me
// foldBudget use corrupt ginta tha -> bundle assertion A5
// "budget corrupt line 1", report exit 1 (twin + muse.ai
// dono par). Class-fix: known-event registry + per-event
// shape; asal corrupt line ab bhi fail-closed.

import (
	"strings"
	"testing"
)

const n213PlannerRow = `{"ts":"2026-12-31T00:00:00+05:30","event":"planner-module-order","changed":false,"modules":["a01","a05"],"note":"planner module-order: explicit --modules/all kram sammanit, planner reorder 0 (user kram hi chalega)"}` + "\n"

const n213PlanRow = `{"ts":"2026-12-31T00:00:01+05:30","event":"budget-plan","total":100,"reserve":20,"reserve_reason":"r","allocations":[{"name":"sqli-deep","base_cap":80,"lease":80,"value":1,"reason":"r"}]}` + "\n"

func TestNext213PlannerRowBudgetBundlePasses(t *testing.T) {
	dir := t.TempDir()
	// Asal hunt kram: planner row pehle, fir plan, fir
	// NEXT146/135 non-plan rows -- sab known shape.
	n139Write(t, dir, "budget.jsonl", n213PlannerRow+n213PlanRow+
		`{"event":"execution-order","planned":[{"name":"sqli-deep","value":1,"lease":80,"base_cap":80,"phase":1,"fixed_index":0}],"allocator_active":true,"total_volume":3600}`+"\n"+
		`{"event":"runner-executed","name":"sqli-deep","probes":3,"candidates":0,"capped":false,"skips":0}`+"\n"+
		`{"event":"chain-reserve-spend","class":"chain","spent":5,"generations":1,"probed":1}`+"\n"+
		`{"event":"reserve-blocked","class":"authz-api-race","outcome":"blocked:no-own-pair","probes":0,"spent":0}`+"\n"+
		`{"event":"reserve-release","class":"release-back","outcome":"blocked:no-release-candidate","probes":0,"spent":0}`+"\n"+
		`{"event":"reserve-consumer","class":"authz-api-race","outcome":"probed-clean","probes":3,"candidates":0}`+"\n")
	m := n139Model(dir)
	b := m.Ledgers.Budget
	if b.Corrupt != 0 || !b.PlanPresent || !b.PlannerOrderPresent ||
		b.PlannerOrderChanged || len(b.PlannerModules) != 2 ||
		b.Total != 100 || b.Reserve != 20 || b.Executed != 1 {
		t.Fatalf("budget fold galat: %+v", b)
	}
	if err := assertLedgerBundle(m, n139Files(m)); err != nil {
		t.Fatalf("planner-row bundle assert fail (A5 bug wapas): %v", err)
	}
	sec := budgetSectionMD(m)
	if !strings.Contains(sec, "planner-module-order: changed=false") {
		t.Fatalf("budget section me planner hisaab nahi:\n%s", sec)
	}
}

func TestNext213PlannerOnlyNoPlanNamed(t *testing.T) {
	dir := t.TempDir()
	n139Write(t, dir, "budget.jsonl", n213PlannerRow)
	m := n139Model(dir)
	if m.Ledgers.Budget.Corrupt != 0 || m.Ledgers.Budget.PlanPresent {
		t.Fatalf("planner-only fold galat: %+v", m.Ledgers.Budget)
	}
	if err := assertLedgerBundle(m, n139Files(m)); err != nil {
		t.Fatalf("planner-only assert fail: %v", err)
	}
	sec := budgetSectionMD(m)
	if !strings.Contains(sec, "budget: not-recorded") ||
		!strings.Contains(sec, "planner-module-order") {
		t.Fatalf("planner-only section named nahi:\n%s", sec)
	}
}

func TestNext213CorruptBudgetRowsStillFail(t *testing.T) {
	cases := []struct{ name, content string }{
		{"bad-json", n213PlannerRow + "{corrupt\n"},
		{"unknown-event", n213PlanRow + `{"event":"ajnabi-event","spent":1}` + "\n"},
		{"null-row", n213PlanRow + "null\n"},
		{"array-row", n213PlanRow + `[1,2]` + "\n"},
		{"missing-event-no-shape", n213PlanRow + `{"foo":1}` + "\n"},
		{"planner-missing-modules", `{"event":"planner-module-order","changed":true,"note":"x"}` + "\n" + n213PlanRow},
		{"planner-modules-wrong-type", `{"event":"planner-module-order","changed":true,"modules":"a01","note":"x"}` + "\n" + n213PlanRow},
		{"planner-empty-note", `{"event":"planner-module-order","changed":true,"modules":["a01"],"note":""}` + "\n" + n213PlanRow},
		{"plan-missing-allocations", `{"event":"budget-plan","total":100,"reserve":20}` + "\n"},
		{"plan-lease-over-base", `{"event":"budget-plan","total":120,"reserve":20,"allocations":[{"name":"sqli-deep","base_cap":80,"lease":100,"value":1,"reason":"r"}]}` + "\n"},
		{"reserve-spend-negative", n213PlanRow + `{"event":"reserve-spend","class":"authz-api-race","spent":-3}` + "\n"},
		{"reserve-spend-unknown-class", n213PlanRow + `{"event":"reserve-spend","class":"ajnabi","spent":3}` + "\n"},
		{"runner-executed-no-name", n213PlanRow + `{"event":"runner-executed","probes":1}` + "\n"},
		{"execution-order-no-planned", n213PlanRow + `{"event":"execution-order","total_volume":3600}` + "\n"},
		{"reserve-blocked-no-outcome", n213PlanRow + `{"event":"reserve-blocked","class":"authz-api-race","spent":0}` + "\n"},
		{"reconcile-missing-keys", n213PlanRow + `{"event":"reserve-reconcile","reserve":20,"left":20}` + "\n"},
	}
	for _, tc := range cases {
		dir := t.TempDir()
		n139Write(t, dir, "budget.jsonl", tc.content)
		m := n139Model(dir)
		if m.Ledgers.Budget.Corrupt == 0 {
			t.Fatalf("%s: corrupt 0 gina gaya (fake PASS)", tc.name)
		}
		if err := assertLedgerBundle(m, n139Files(m)); err == nil {
			t.Fatalf("%s: gate pass ho gaya (fake PASS)", tc.name)
		}
	}
}

func TestNext213LegacyEmptyEventPlanShape(t *testing.T) {
	dir := t.TempDir()
	// Event-less purani plan-shape row chalegi; bina shape
	// wali upar corrupt sabit hai.
	n139Write(t, dir, "budget.jsonl",
		`{"total":100,"reserve":20,"reserve_reason":"r","allocations":[{"name":"sqli-deep","base_cap":80,"lease":80,"value":1,"reason":"r"}]}`+"\n")
	m := n139Model(dir)
	if m.Ledgers.Budget.Corrupt != 0 || !m.Ledgers.Budget.PlanPresent {
		t.Fatalf("legacy plan fold galat: %+v", m.Ledgers.Budget)
	}
	if err := assertLedgerBundle(m, n139Files(m)); err != nil {
		t.Fatalf("legacy plan assert fail: %v", err)
	}
}
