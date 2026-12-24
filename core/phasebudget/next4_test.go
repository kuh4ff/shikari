package phasebudget

import (
	"strings"
	"testing"
	"time"
)

// next4: reserve point is 3/4 of cap (documented + message),
// not 1/2. 0.155 reserve-deferred cloudlist/mapcidr/censys/
// cloud-enum at elapsed ~8m26 of a 12m cap -- past 1/2 (6m),
// inside the documented 3/4 reserve (9m).
func TestNext4ReserveThreeQuarters(t *testing.T) {
	b := New("discover", 400*time.Millisecond, time.Hour)
	b.EssentialCap = time.Hour
	time.Sleep(250 * time.Millisecond) // past 1/2, inside 3/4
	if !b.Allow("cewl") {
		t.Fatalf("optional tail inside 3/4 reserve must run, reason=%q", b.SkipReasonFor("cewl"))
	}
	time.Sleep(120 * time.Millisecond) // past 3/4, inside cap
	if b.Allow("urlcrazy") {
		t.Fatal("optional tail past 3/4 reserve with essential pending must defer")
	}
	if r := b.SkipReasonFor("urlcrazy"); !strings.Contains(r, "budget-reserved:discover") {
		t.Fatalf("urlcrazy reason=%q want budget-reserved:discover", r)
	}
}
