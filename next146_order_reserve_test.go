package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/planner"
	"shikari/discovery"
)

func next146Entries() []deepRunnerEntry {
	specs := budgetRunnerSpecs()
	entries := make([]deepRunnerEntry, 0, len(specs))
	for i, s := range specs {
		phase := 1
		pin := ""
		if s.Name == "hpp-deep" {
			phase = 2
			pin = hppPinReason146
		}
		entries = append(entries, deepRunnerEntry{Name: s.Name, Phase: phase, FixedIndex: i, PinReason: pin})
	}
	return entries
}

func next146TwinA() planner.BudgetPlan {
	return planner.AllocateBudget([]planner.Hypothesis{
		{Class: planner.ClassInjection, PayoffRank: 3, ProfileScore: 20, Families: []string{"sqli"}},
		{Class: planner.ClassInjection, PayoffRank: 3, ProfileScore: 20, Families: []string{"xss"}},
	}, budgetRunnerSpecs())
}

func next146TwinB() planner.BudgetPlan {
	return planner.AllocateBudget([]planner.Hypothesis{
		{Class: planner.ClassAuthz, PayoffRank: 1, ProfileScore: 20, Families: []string{"idor-bola"}},
		{Class: planner.ClassLogic, PayoffRank: 2, ProfileScore: 20, Families: []string{"business-logic"}},
		{Class: planner.ClassAPISurface, PayoffRank: 4, ProfileScore: 10, Families: []string{"api"}},
		{Class: planner.ClassRace, PayoffRank: 5, Families: []string{"race"}},
	}, budgetRunnerSpecs())
}

func readBudgetRows(t *testing.T, dir string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "budget.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("budget row parse: %v (%s)", err, line)
		}
		rows = append(rows, row)
	}
	return rows
}

func TestNext146ExecutionOrderRankDriven(t *testing.T) {
	entries := next146Entries()
	twinA, twinB := next146TwinA(), next146TwinB()
	ordA := orderDeepRunners(entries, &twinA)
	ordB := orderDeepRunners(entries, &twinB)
	if ordA[0].Name != "sqli-deep" || ordA[1].Name != "xss-deep" {
		t.Fatalf("Twin A order %s,%s want sqli,xss pehle (value)", ordA[0].Name, ordA[1].Name)
	}
	same := true
	for i := range ordA {
		if ordA[i].Name != ordB[i].Name {
			same = false
		}
	}
	if same {
		t.Fatal("Twin A/B kram ek hi -- rank-driven nahi")
	}
	// Journal planned kram value/lease/phase/pin ke saath.
	dir := t.TempDir()
	writeExecutionOrderJournal(dir, ordA, &twinA, false)
	rows := readBudgetRows(t, dir)
	if len(rows) != 1 || rows[0]["event"] != "execution-order" {
		t.Fatalf("execution-order row nahi: %+v", rows)
	}
	planned, _ := rows[0]["planned"].([]any)
	if len(planned) != 11 {
		t.Fatalf("planned %d want 11 (10 rank + 1 pin)", len(planned))
	}
	first, _ := planned[0].(map[string]any)
	if first["name"] != "sqli-deep" || first["value"].(float64) <= 0 || first["lease"].(float64) <= 0 {
		t.Fatalf("planned pehla row galat: %+v", first)
	}
	if !strings.Contains(rows[0]["reason"].(string), "10 rank + 1 phase-pinned") {
		t.Fatalf("daava seema named nahi: %v", rows[0]["reason"])
	}
}

func TestNext146ExecutionOrderInactiveAllocatorFixed(t *testing.T) {
	plan := planner.AllocateBudget(nil, budgetRunnerSpecs())
	if plan.Active {
		t.Fatal("hypothesis 0 par allocator active bola")
	}
	ord := orderDeepRunners(next146Entries(), &plan)
	want := []string{"ssrf-deep", "open-redirect-deep", "sqli-deep", "xss-deep", "crlf-deep",
		"ssti-deep", "ldap-deep", "nosql-deep", "ssi-deep", "xpath-deep", "hpp-deep"}
	for i, w := range want {
		if ord[i].Name != w {
			t.Fatalf("inactive kram[%d]=%s want %s (byte-for-byte purana)", i, ord[i].Name, w)
		}
	}
	dir := t.TempDir()
	writeExecutionOrderJournal(dir, ord, &plan, false)
	rows := readBudgetRows(t, dir)
	if rows[0]["allocator_active"] != false ||
		!strings.Contains(rows[0]["allocator_note"].(string), "inactive named") {
		t.Fatalf("inactive named nahi: %+v", rows[0])
	}
}

func TestNext146ExecutionOrderTieBreakFixedIndex(t *testing.T) {
	plan := planner.BudgetPlan{Active: true, Allocations: []planner.BudgetAllocation{
		{Name: "xpath-deep", Value: 50, Lease: 200, BaseCap: 200},
		{Name: "crlf-deep", Value: 50, Lease: 200, BaseCap: 200},
		{Name: "ssrf-deep", Value: 50, Lease: 200, BaseCap: 200},
	}}
	entries := []deepRunnerEntry{
		{Name: "xpath-deep", Phase: 1, FixedIndex: 9},
		{Name: "crlf-deep", Phase: 1, FixedIndex: 4},
		{Name: "ssrf-deep", Phase: 1, FixedIndex: 0},
	}
	ord := orderDeepRunners(entries, &plan)
	if ord[0].Name != "ssrf-deep" || ord[1].Name != "crlf-deep" || ord[2].Name != "xpath-deep" {
		t.Fatalf("tie-break naam-kram gaya: %v", []string{ord[0].Name, ord[1].Name, ord[2].Name})
	}
}

func TestNext146HPPPhasePinNamed(t *testing.T) {
	plan := planner.AllocateBudget([]planner.Hypothesis{
		{Class: planner.ClassInjection, PayoffRank: 1, ProfileScore: 20, Families: []string{"hpp"}},
	}, budgetRunnerSpecs())
	ord := orderDeepRunners(next146Entries(), &plan)
	last := ord[len(ord)-1]
	if last.Name != "hpp-deep" || last.Phase != 2 || last.PinReason != hppPinReason146 {
		t.Fatalf("hpp pin galat: %+v", last)
	}
	dir := t.TempDir()
	writeExecutionOrderJournal(dir, ord, &plan, false)
	rows := readBudgetRows(t, dir)
	planned, _ := rows[0]["planned"].([]any)
	hpp, _ := planned[len(planned)-1].(map[string]any)
	if hpp["pin_reason"] != hppPinReason146 {
		t.Fatalf("journal pin wajah gayab: %+v", hpp)
	}
	pins, _ := rows[0]["pins"].([]any)
	if len(pins) != 4 {
		t.Fatalf("pins %d want 4 (payload/post/ws/hpp)", len(pins))
	}
}

func TestNext146ExecutionJournalPlannedVsExecuted(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string, probes int, capped bool) deepRunnerEntry {
		return deepRunnerEntry{Name: name, Phase: 1, Run: func(ctx context.Context, inv discovery.Inventory, lease int) deepResult {
			return deepResult{Candidates: []core.Candidate{{ID: name + "-cand"}}, Probes: probes, Capped: capped}
		}}
	}
	ordered := []deepRunnerEntry{mk("sqli-deep", 10, true), mk("xss-deep", 7, false)}
	plan := next146TwinA()
	writeExecutionOrderJournal(dir, append(append([]deepRunnerEntry{}, ordered...),
		deepRunnerEntry{Name: "hpp-deep", Phase: 2, FixedIndex: 10, PinReason: hppPinReason146}), &plan, false)
	deepSent := 0
	var appended []core.Candidate
	executed := runDeepTable(dir, ordered, discovery.Inventory{}, nil,
		func(string) {}, func(p int) { deepSent += p },
		func(c []core.Candidate) { appended = append(appended, c...) })
	if len(executed) != 2 || deepSent != 17 || len(appended) != 2 {
		t.Fatalf("loop hisaab galat executed=%+v deepSent=%d appended=%d", executed, deepSent, len(appended))
	}
	rows := readBudgetRows(t, dir)
	planned, executedRows := 0, 0
	probesSum := 0
	for _, r := range rows {
		switch r["event"] {
		case "execution-order":
			planned = len(r["planned"].([]any))
		case "runner-executed":
			executedRows++
			probesSum += int(r["probes"].(float64))
		}
	}
	// Planned 3, executed 2: hpp planned me hai executed me
	// nahi = abhi nahi chala, farak journal se sabit.
	// Stats barabari: executed probes jod = deepSent.
	if planned != 3 || executedRows != 2 || probesSum != deepSent {
		t.Fatalf("planned/executed/stats mel nahi planned=%d executed=%d probes=%d deepSent=%d",
			planned, executedRows, probesSum, deepSent)
	}
}

func TestNext146ReserveLedgerFailClosed(t *testing.T) {
	plan := next146TwinB()
	ledger := newReserveLedger(&plan, plan.Reserve, "normal", false)
	if ok, why := ledger.TrySpend("chain", plan.Reserve+1, "probe"); ok || why == "" {
		t.Fatalf("over-cap kharch pass: ok=%v why=%q", ok, why)
	}
	if ledger.Left() != plan.Reserve || ledger.Spent["chain"] != 0 {
		t.Fatalf("fail-closed ke baad kharch jud gaya: %+v left=%d", ledger.Spent, ledger.Left())
	}
	if ok, _ := ledger.TrySpend("ajnabi-class", 1, "probe"); ok {
		t.Fatal("ajnabi class kharch pass")
	}
	if ok, _ := ledger.TrySpend("chain", ledger.ChainCap, "chain hop"); !ok {
		t.Fatal("chain cap tak kharch ruka")
	}
	if ok, why := ledger.TrySpend("chain", 1, "ek aur"); ok || why == "" {
		t.Fatal("chain cap ke upar kharch pass -- dusre class ka hissa chup-chaap mila")
	}
	if ledger.Left() < 0 {
		t.Fatal("ReserveLeft negative gaya")
	}
}

func TestNext146ReserveDemandClassShare(t *testing.T) {
	plan := next146TwinB()
	if plan.Total != 3600 {
		t.Fatalf("total %d want 3600", plan.Total)
	}
	if plan.ReserveChainCap+plan.ReserveAuthzCap != plan.Reserve {
		t.Fatalf("class split nahi judta chain=%d authz=%d reserve=%d",
			plan.ReserveChainCap, plan.ReserveAuthzCap, plan.Reserve)
	}
	if plan.ReserveChainCap < 77 {
		t.Fatalf("chain floor 77 toota: %d", plan.ReserveChainCap)
	}
	sum := plan.Reserve
	for _, a := range plan.Allocations {
		sum += a.Lease
		if a.Lease < a.BaseCap*3/4 {
			t.Fatalf("%s lease floor 75%% toota", a.Name)
		}
	}
	if sum != 3600 {
		t.Fatalf("leases+reserve=%d want 3600 (kul purana hi)", sum)
	}
	// Sirf chain-entry: saara reserve chain class.
	chainOnly := planner.AllocateBudget([]planner.Hypothesis{
		{Class: planner.ClassInjection, PayoffRank: 3, Families: []string{"cors"}, ChainEntry: true},
	}, budgetRunnerSpecs())
	if chainOnly.Reserve != 77 || chainOnly.ReserveChainCap != 77 || chainOnly.ReserveAuthzCap != 0 {
		t.Fatalf("chain-only split galat: %+v", chainOnly)
	}
}

func TestNext146AuthzReserveConsumerBlockedNoPair(t *testing.T) {
	dir := t.TempDir()
	plan := next146TwinB()
	ledger := newReserveLedger(&plan, plan.Reserve, "normal", false)
	ran := 0
	in := reserveConsumerInput{
		RunDir: dir, Plan: &plan, Ledger: ledger,
		Hyps: []planner.Hypothesis{
			{ID: "h1", Class: planner.ClassAuthz, Endpoint: "GET /api/user/1", Param: "id"},
			{ID: "h2", Class: planner.ClassAPISurface, Endpoint: "POST /api/user", Param: "role"},
			{ID: "h3", Class: planner.ClassRace, Endpoint: "POST /api/coupon", Param: "code"},
		},
		Approved: map[string]bool{},
		AuthzProbe: func(hyp planner.Hypothesis, rawURL string) (int, []core.Candidate, string, string) {
			ran++
			return 3, nil, "probed-clean", "lab"
		},
	}
	cands := runAuthzAPIReserveConsumer(in)
	if ran != 0 || len(cands) != 0 || ledger.spentTotal() != 0 {
		t.Fatalf("bina pair/approve chala: ran=%d cands=%d spent=%d", ran, len(cands), ledger.spentTotal())
	}
	if ledger.Left() != plan.Reserve {
		t.Fatalf("blocked hissa release pool me nahi gaya left=%d reserve=%d", ledger.Left(), plan.Reserve)
	}
	rows := readBudgetRows(t, dir)
	seen := map[string]bool{}
	for _, r := range rows {
		if r["event"] == "reserve-blocked" {
			seen[r["outcome"].(string)] = true
			if !strings.Contains(r["reason"].(string), "budget approve ka badal") {
				t.Fatalf("blocked row me approve line gayab: %+v", r)
			}
		}
	}
	if !seen["blocked:no-own-pair"] || !seen["blocked:approve-gate"] {
		t.Fatalf("blocked outcome named nahi: %v", seen)
	}
	// Smuggling khaas: bina approve ran 0 gate test alag
	// pack test me hai (TestNext146SmugglingCellApproveGate).
}

func TestNext146ReleaseBackCappedRunnerNotTestedOnly(t *testing.T) {
	dir := t.TempDir()
	plan := next146TwinB()
	ledger := newReserveLedger(&plan, plan.Reserve, "normal", false)
	// Chain+authz kharch ke baad pool bacha hai.
	if ok, _ := ledger.TrySpend("chain", 10, "lab chain"); !ok {
		t.Fatal("chain spend ruka")
	}
	var gotInv discovery.Inventory
	gotLease := 0
	entry := deepRunnerEntry{Name: "sqli-deep", Phase: 1, FixedIndex: 2,
		Run: func(ctx context.Context, inv discovery.Inventory, lease int) deepResult {
			gotInv, gotLease = inv, lease
			return deepResult{Probes: 5, Candidates: []core.Candidate{
				{ID: "dup"}, {ID: "naya"},
			}}
		}}
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/search", URL: "http://127.0.0.1/search", Params: []string{"q", "page"}},
		{Method: "GET", Path: "/other", URL: "http://127.0.0.1/other", Params: []string{"x"}},
	}}
	in := reserveConsumerInput{
		RunDir: dir, Plan: &plan, Ledger: ledger, Inv: inv,
		Table:    []deepRunnerEntry{entry},
		Executed: []runnerExecutedRecord{{Name: "sqli-deep", Probes: 100, Capped: true}},
		Cells: []core.CellRecord{{
			Endpoint: "http://127.0.0.1/search", Param: "q", ParamKind: "query",
			Class: "sqli", Method: "none-attempted", Runner: "sqli-deep",
			Verdict: core.CellNotTested, Reason: "budget-cap: sqli-deep cap reached before this point was probed",
		}},
		Existing: []core.Candidate{{ID: "dup"}},
	}
	// sqli lease kata hona chahiye Twin B me; na ho to test
	// ka aadhar hi galat hai, named fail.
	a, _ := plan.AllocationFor("sqli-deep")
	if a.Lease >= a.BaseCap {
		t.Fatalf("Twin B sqli lease kata nahi: %+v", a)
	}
	cands := runReleaseBack(in)
	if len(cands) != 1 || cands[0].ID != "naya" {
		t.Fatalf("dedup galat: %+v", cands)
	}
	if gotLease <= 0 || gotLease > a.BaseCap-a.Lease {
		t.Fatalf("pass cap kata hisse se zyada: lease=%d kata=%d", gotLease, a.BaseCap-a.Lease)
	}
	if len(gotInv.Endpoints) != 1 || gotInv.Endpoints[0].Path != "/search" ||
		len(gotInv.Endpoints[0].Params) != 1 || gotInv.Endpoints[0].Params[0] != "q" {
		t.Fatalf("filtered inventory not-tested point par nahi: %+v", gotInv.Endpoints)
	}
	if ledger.Spent["release-back"] != 5 {
		t.Fatalf("release kharch asal probe se nahi gina: %+v", ledger.Spent)
	}
	rows := readBudgetRows(t, dir)
	found := false
	for _, r := range rows {
		if r["event"] == "reserve-release" && r["outcome"] == "probed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("reserve-release probed row gayab: %+v", rows)
	}
}

func TestNext146ReleaseBackNoCandidateNamed(t *testing.T) {
	dir := t.TempDir()
	plan := next146TwinB()
	ledger := newReserveLedger(&plan, plan.Reserve, "normal", false)
	in := reserveConsumerInput{RunDir: dir, Plan: &plan, Ledger: ledger}
	cands := runReleaseBack(in)
	if len(cands) != 0 || ledger.spentTotal() != 0 {
		t.Fatalf("ummidwar bina pass chala: cands=%d spent=%d", len(cands), ledger.spentTotal())
	}
	rows := readBudgetRows(t, dir)
	if len(rows) != 1 || rows[0]["event"] != "reserve-release" ||
		rows[0]["outcome"] != "blocked:no-release-candidate" ||
		!strings.Contains(rows[0]["reason"].(string), "spray") {
		t.Fatalf("release 0 wajah named nahi: %+v", rows)
	}
	if ledger.Left() != plan.Reserve {
		t.Fatalf("bacha reserve left me nahi dikha: %d", ledger.Left())
	}
}

func TestNext146ReserveReconcileTotal3600(t *testing.T) {
	dir := t.TempDir()
	plan := next146TwinB()
	ledger := newReserveLedger(&plan, plan.Reserve, "normal", false)
	ledger.OnSpend = func(class string, n int, reason string) {
		appendBudgetJournalRow(dir, map[string]any{
			"event": "reserve-spend", "class": class, "spent": n, "reason": reason})
	}
	for class, n := range map[string]int{"chain": 20, "authz-api-race": 3, "release-back": 5} {
		if ok, why := ledger.TrySpend(class, n, "lab"); !ok {
			t.Fatalf("%s spend ruka: %s", class, why)
		}
	}
	chain, authz, release, left, ok := ledger.Reconcile()
	if !ok || chain+authz+release+left != plan.Reserve {
		t.Fatalf("reconcile nahi judta %d+%d+%d+%d != %d", chain, authz, release, left, plan.Reserve)
	}
	leases := 0
	for _, a := range plan.Allocations {
		leases += a.Lease
	}
	if leases+plan.Reserve != 3600 || plan.Total != 3600 {
		t.Fatalf("kul 3600 toota leases=%d reserve=%d total=%d", leases, plan.Reserve, plan.Total)
	}
	writeReserveReconcileJournal(dir, ledger)
	rows := readBudgetRows(t, dir)
	last := rows[len(rows)-1]
	if last["event"] != "reserve-reconcile" || last["reconciles"] != true ||
		int(last["total_volume"].(float64)) != 3600 {
		t.Fatalf("reconcile journal row galat: %+v", last)
	}
}

func TestNext146AggressiveReserveScaleLedger(t *testing.T) {
	plan := next146TwinB()
	scaled, note := aggressiveReserveScale142(plan.Reserve, plan.Reserve*5, 1)
	if scaled != plan.Reserve*5 {
		t.Fatalf("scaled reserve %d want %d", scaled, plan.Reserve*5)
	}
	ledger := newReserveLedger(&plan, scaled, note, true)
	if ledger.ChainCap+ledger.AuthzCap != scaled {
		t.Fatalf("aggressive class cap nahi judta chain=%d authz=%d scaled=%d",
			ledger.ChainCap, ledger.AuthzCap, scaled)
	}
	// Per-hop cap 24 waisa hi: chain generation input ka
	// per-hop cap hunt wire me 24 bandha hai, ledger use
	// badalta nahi.
	dir := t.TempDir()
	writeExecutionOrderJournal(dir, orderDeepRunners(next146Entries(), &plan), &plan, true)
	writeReserveReconcileJournal(dir, ledger)
	rows := readBudgetRows(t, dir)
	if int(rows[0]["total_volume"].(float64)) != 18000 ||
		!strings.Contains(rows[0]["scale_note"].(string), "18000") ||
		!strings.Contains(rows[0]["scale_note"].(string), "order nahi badalta") {
		t.Fatalf("aggressive scale journal line galat: %+v", rows[0])
	}
	// Order aggressive me waisa hi value se.
	normal := orderDeepRunners(next146Entries(), &plan)
	planned := rows[0]["planned"].([]any)
	for i, pr := range planned {
		if pr.(map[string]any)["name"] != normal[i].Name {
			t.Fatalf("aggressive order badla [%d]", i)
		}
	}
}

func TestNext146K4AssertionOrderInside(t *testing.T) {
	dir := t.TempDir()
	plan := next146TwinB()
	ledger := newReserveLedger(&plan, plan.Reserve, "normal", false)
	appendBudgetJournalRow(dir, map[string]any{
		"event": "budget-plan", "total": plan.Total, "reserve": plan.Reserve,
		"reserve_reason": plan.ReserveReason, "allocations": plan.Allocations,
		"allocator_active":  plan.Active,
		"reserve_chain_cap": plan.ReserveChainCap, "reserve_authz_api_race_cap": plan.ReserveAuthzCap})
	writeExecutionOrderJournal(dir, orderDeepRunners(next146Entries(), &plan), &plan, false)
	appendBudgetJournalRow(dir, map[string]any{
		"event": "runner-executed", "name": "ssrf-deep", "probes": 1, "candidates": 0, "capped": false})
	writeReserveReconcileJournal(dir, ledger)
	data, err := os.ReadFile(filepath.Join(dir, "budget.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	d := foldBudget(data, ledgerCommon{Present: true})
	if !d.OrderPresent || d.Executed != 1 || !d.ReconcilePresent {
		t.Fatalf("fold order/executed/reconcile gayab: %+v", d)
	}
	m := n139Model(dir)
	if m.Ledgers.Budget.OrderPresent != d.OrderPresent {
		t.Fatalf("disk se load order gayab: %+v", m.Ledgers.Budget)
	}
	section := budgetSectionMD(m)
	if !strings.Contains(section, "- execution-order:") ||
		!strings.Contains(section, "reserve teen class reconcile") ||
		!strings.Contains(section, "10 rank + 1 hpp phase-pinned") {
		t.Fatalf("budget section order line gayab:\n%s", section)
	}
	// Assertion andar: order line gayab ho to fail-closed.
	files := n139Files(m)
	if err := assertLedgerBundle(m, files); err != nil {
		t.Fatalf("order line ke saath K4 assertion fail: %v", err)
	}
	broken := n139Files(m)
	broken["report.md"] = []byte(strings.Replace(string(broken["report.md"]),
		"- execution-order:", "- order-gayab:", 1))
	if err := assertLedgerBundle(m, broken); err == nil ||
		!strings.Contains(err.Error(), "execution-order") {
		t.Fatalf("order line gayab par assertion pass -- K4 pin dheela: %v", err)
	}
}
