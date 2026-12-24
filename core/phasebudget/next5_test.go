package phasebudget

import (
	"strings"
	"testing"
	"time"
)

// next5: deep-pages own lane. 0.156 elapsed 18m06 > hard 17m
// deferred deep-pages (+8 links) to post-hunt tail. First
// deep-pages call always runs (page-cap bounded); a call past
// its own EssentialCap window defers named /deep-pages.
func TestNext5DeepPagesOwnLane(t *testing.T) {
	b := New("discover", 100*time.Millisecond, time.Hour)
	b.EssentialCap = 100 * time.Millisecond
	time.Sleep(250 * time.Millisecond) // past cap+essential hard
	if b.Allow("urlfinder") {
		t.Fatal("JS-lane urlfinder past hard deadline must defer")
	}
	if !b.Allow("deep-pages") {
		t.Fatalf("deep-pages first call past hard must run, reason=%q", b.SkipReasonFor("deep-pages"))
	}
	for _, d := range b.Deferred() {
		if d == "deep-pages" {
			t.Fatal("deep-pages must not be deferred on first call")
		}
	}
	time.Sleep(150 * time.Millisecond) // past own window
	if b.Allow("deep-pages") {
		t.Fatal("deep-pages past own window must defer")
	}
	if r := b.SkipReasonFor("deep-pages"); !strings.Contains(r, "/deep-pages") {
		t.Fatalf("reason=%q want /deep-pages", r)
	}
}

// next5: instant-gate tools reach their runner named-skip past
// reserve/cap; cloud-enum (30s WSL probe, keyless run) does not.
func TestNext5InstantGateExempt(t *testing.T) {
	b := New("discover", 100*time.Millisecond, time.Hour)
	b.EssentialCap = time.Hour
	time.Sleep(150 * time.Millisecond) // past cap, essential pending
	for _, tool := range []string{"cloudlist", "mapcidr", "censys", "exploitdb"} {
		if !b.Allow(tool) {
			t.Errorf("%s instant-gate must reach runner, reason=%q", tool, b.SkipReasonFor(tool))
		}
	}
	if b.Allow("cloud-enum") {
		t.Error("cloud-enum must stay budget-gated (not instant)")
	}
	for _, d := range b.Deferred() {
		if d == "cloudlist" || d == "mapcidr" || d == "censys" || d == "exploitdb" {
			t.Errorf("%s must not be in deferred list %v", d, b.Deferred())
		}
	}
}
