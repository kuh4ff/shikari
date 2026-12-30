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
// NEXT134 freeze: pehle ye test asal Sleep(250+120ms) par tha;
// full-suite parallel load me sleep overshoot elapsed ko cap
// 400ms ke paar le gaya aur reason budget-reserved ki jagah
// budget-exhausted (soft cap 0s) aaya -- code sahi, ghadi
// flaky thi. Ab started offset deterministic hai, assertion
// wahi: 250ms (past 1/2, inside 3/4) allow, 370ms (past 3/4,
// inside cap) reserve-defer.
func TestNext4ReserveThreeQuarters(t *testing.T) {
	b := New("discover", 400*time.Millisecond, time.Hour)
	b.EssentialCap = time.Hour
	b.started = time.Now().Add(-250 * time.Millisecond)
	if !b.Allow("cewl") {
		t.Fatalf("optional tail inside 3/4 reserve must run, reason=%q", b.SkipReasonFor("cewl"))
	}
	b.started = time.Now().Add(-370 * time.Millisecond)
	if b.Allow("urlcrazy") {
		t.Fatal("optional tail past 3/4 reserve with essential pending must defer")
	}
	if r := b.SkipReasonFor("urlcrazy"); !strings.Contains(r, "budget-reserved:discover") {
		t.Fatalf("urlcrazy reason=%q want budget-reserved:discover", r)
	}
}
