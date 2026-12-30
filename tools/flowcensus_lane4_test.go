package tools

import (
	"testing"

	"shikari/core/multiflow"
)

// Census sach pinned 22 Dec 2026 combine (post delete-catalog,
// gin kar verify): if a
// sibling lane seeds more flows these numbers move and the
// test must be updated with the new distinct count, not
// weakened.
func TestSeededCensusDistinctCounts(t *testing.T) {
	c := CensusSeededFlows()
	if c.Tools != 152 || c.Flows != 443 || c.FlowRows != 443 || len(c.DuplicateIDs) != 0 {
		t.Fatalf("tools=%d flows=%d rows=%d dupes=%v", c.Tools, c.Flows, c.FlowRows, c.DuplicateIDs)
	}
	if c.Auto != 274 || c.Manual != 37 || c.Approve != 132 {
		t.Fatalf("auto=%d manual=%d approve=%d", c.Auto, c.Manual, c.Approve)
	}
	if len(c.ApproveClasses) != 12 {
		t.Fatalf("approve classes = %v", c.ApproveClasses)
	}
	wantApprove := map[string]int{
		"payloads":      72,          // deepwave: xsser x3 + zaproxy active x2 payloads->exploit "bruteforce": 8, "network-enum": 1,
		"offline-crack": 5, "dns": 5, // NEXT116 massdns conversion "exploit": 25, "portscan": 6,
		"replay": 6, "mail-send": 1, "cloud-write": 1,
		"secret-validation": 1, "verify-secret": 1,
	}
	for class, n := range wantApprove {
		if c.ApproveClasses[class] != n {
			t.Fatalf("approve %s = %d, want %d", class, c.ApproveClasses[class], n)
		}
	}
	if c.ClassFlows["web-pipeline"] != 341 || c.ClassFlows["catalog-only"] != 36 ||
		c.ClassFlows["network"] != 29 || c.ClassFlows["offline-analysis"] != 37 ||
		c.ClassFlows["wireless"] != 0 {
		t.Fatalf("class flows = %v", c.ClassFlows)
	}
	if c.Platforms["wsl"] != 137 || c.Platforms["either"] != 306 {
		t.Fatalf("platforms = %v", c.Platforms)
	}
	// NEXT33: cloudlist auth own-account -> "" (provider
	// credential is the keys gate, not a web session; the
	// own-account value blocked it forever as no-session).
	if c.Auth["own-session"] != 20 || c.Auth["own-account"] != 0 {
		t.Fatalf("auth = %v", c.Auth)
	}
	// ALLRUN successor Lane2 (25 Dec): gotator 2 + mapcidr 3
	// seeded offline=true (local file math, no network), so
	// OfflineBudget 78 -> 83. Measured truth, gate unchanged.
	// NEXT35: cewl.f1 offline-jhooth fix (live spider, phase
	// discover + offline:false), OfflineBudget 83 -> 82.
	// NEXT37: subjs f1/f2 (live-host JS fetch, web-pipeline)
	// + paramspider f1/f2 (archive provider query) bhi
	// offline-jhooth the, offline:false, OfflineBudget
	// 82 -> 78. Executor offline-built/lease pin discovery
	// lane ka hai, merge par supersede hoga (named).
	if c.KeyFlows != 17 || len(c.Keys) != 10 || c.SupersededBy != 4 || c.OfflineBudget != 78 {
		t.Fatalf("keyFlows=%d keys=%d superseded=%d offline=%d",
			c.KeyFlows, len(c.Keys), c.SupersededBy, c.OfflineBudget)
	}
	// The old 4-class wire whitelist left 8 classes/20 flows
	// with no grant path.
	unhonoured := c.UnhonouredApproveClasses([]string{"portscan", "payloads", "bruteforce", "exploit"})
	total := 0
	for _, n := range unhonoured {
		total += n
	}
	if len(unhonoured) != 8 || total != 21 {
		t.Fatalf("unhonoured = %v (%d flows)", unhonoured, total)
	}
}

// Every seeded flow gets exactly one terminal row in a
// bare web hunt; none claims executed; manual/catalog/
// network/wireless are named, not missing.
func TestSeededTerminalAccountsNoMiss(t *testing.T) {
	accounts := SeededTerminalAccounts(nil, multiflow.AccountContext{
		HuntKind: "web", Signals: map[string]bool{"scope.root": true, "host.live": true},
	}, map[string]bool{"file.staged:*": true, "ip.resolved": true, "cidr.in-scope": true})
	if len(accounts) != 443 {
		t.Fatalf("accounts = %d, want 443 distinct", len(accounts))
	}
	byState, executed := multiflow.AccountSummary(accounts)
	if executed != 0 {
		t.Fatalf("executed = %d with no job records (fake run!)", executed)
	}
	sum := 0
	for _, n := range byState {
		sum += n
	}
	if sum != 443 {
		t.Fatalf("byState sum = %d (%v)", sum, byState)
	}
	if byState[multiflow.StateManual] != 33 { // 37 manual - 4 superseded-static (NEXT116 massdns)
		t.Fatalf("manual = %d (%v)", byState[multiflow.StateManual], byState)
	}
	if byState[multiflow.StateSuperseded] != 4 {
		t.Fatalf("superseded = %d", byState[multiflow.StateSuperseded])
	}
	if byState[multiflow.StateNotApplicable] == 0 || byState[multiflow.StateBlocked] == 0 ||
		byState[multiflow.StateNotTriggered] == 0 {
		t.Fatalf("missing named states: %v", byState)
	}
	for _, a := range accounts {
		if a.Reason == "" {
			t.Fatalf("%s empty reason", a.FlowID)
		}
	}
	t.Logf("bare web hunt accounting: %v", byState)
}
