package phasebudget

import (
	"strings"
	"testing"
	"time"
)

// Lane L (0.145 girawat): key recon tools are reserve-exempt
// (fast, surface-defining), optional tail still defers past
// the reserve point, and key recon past the FULL cap still
// defers to the budget-tail.
func TestKeyReconReserveExemptLaneL(t *testing.T) {
	b := New("discover", 120*time.Millisecond, time.Hour)
	b.EssentialCap = time.Hour
	time.Sleep(100 * time.Millisecond) // past 3/4 reserve, inside cap
	for _, item := range []string{"asnmap", "uncover", "shodan", "s3scanner", "unfurl"} {
		if !b.Allow(item) {
			t.Fatalf("key recon %s deferred past reserve point, reason=%q", item, b.SkipReasonFor(item))
		}
	}
	if b.Allow("cewl") {
		t.Fatal("optional tail past reserve point must still defer")
	}
	if r := b.SkipReasonFor("cewl"); !strings.Contains(r, "budget-reserved:discover") {
		t.Fatalf("cewl reason=%q want budget-reserved:discover", r)
	}
	// Past the full cap, key recon defers too (budget-tail runs it).
	time.Sleep(60 * time.Millisecond)
	if b.Allow("asnmap") {
		t.Fatal("key recon past full phase cap must defer to budget-tail")
	}
	if r := b.SkipReasonFor("asnmap"); !strings.Contains(r, "budget-exhausted:discover") {
		t.Fatalf("asnmap reason=%q want budget-exhausted:discover", r)
	}
}
