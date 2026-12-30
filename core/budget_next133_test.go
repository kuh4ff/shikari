package core

import "testing"

// NEXT133: BudgetLease DeepCap ko sirf ghata sakta hai.
func TestNext133BudgetLeaseDeepCap(t *testing.T) {
	if got := (RunOptions{}).DeepCap(1200); got != 1200 {
		t.Fatalf("bina lease cap=%d want 1200", got)
	}
	if got := (RunOptions{BudgetLease: 1080}).DeepCap(1200); got != 1080 {
		t.Fatalf("lease cap=%d want 1080", got)
	}
	if got := (RunOptions{BudgetLease: 9999}).DeepCap(1200); got != 1200 {
		t.Fatalf("lease ne volume badhaya: cap=%d want 1200", got)
	}
	if got := (RunOptions{Aggressive: true, BudgetLease: 5400}).DeepCap(1200); got != 5400 {
		t.Fatalf("aggressive lease cap=%d want 5400", got)
	}
}
