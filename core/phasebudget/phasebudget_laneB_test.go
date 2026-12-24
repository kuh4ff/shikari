package phasebudget

import (
	"strings"
	"testing"
	"time"
)

// Lane B run-2 scenario, scaled: optional recon-osint runs
// first and blows the phase cap (amass 6m41s, elapsed 14m27s
// at first cap check), then crawl/fingerprint arrive. They
// must still run: essential surface is exempt from the phase
// cap. Optional tail past the cap still defers, named.
func TestEssentialSurfaceSurvivesCapLaneB(t *testing.T) {
	b := New("discover", 60*time.Millisecond, time.Hour)
	b.EssentialCap = time.Hour
	// Optional recon-osint eats the whole cap.
	if !b.Allow("unfurl") {
		t.Fatal("first optional item inside cap must run")
	}
	time.Sleep(80 * time.Millisecond) // cap blown, run-2 shape
	if b.Allow("asnmap") {
		t.Fatal("optional item past phase cap must defer")
	}
	if r := b.SkipReasonFor("asnmap"); !strings.Contains(r, "budget-exhausted:discover") {
		t.Fatalf("asnmap reason=%q want budget-exhausted:discover", r)
	}
	// Crawl + JS + fingerprint core + deep passes still run.
	for _, item := range []string{"katana", "gospider", "hakrawler", "cariddi",
		"subjs", "getJS", "urlfinder", "page-fetch", "sourcemapper",
		"deep-js", "deep-pages", "whatweb", "tlsx", "cdncheck", "wafme0w", "favirecon"} {
		if !b.Allow(item) {
			t.Fatalf("essential %s deferred past phase cap (run-2 bug), reason=%q",
				item, b.SkipReasonFor(item))
		}
	}
	// Deferred list holds only the optional item.
	if d := b.Deferred(); len(d) != 1 || d[0] != "asnmap" {
		t.Fatalf("deferred=%v want [asnmap] only", d)
	}
}

// Lane B: essential is bounded, not unbounded. Past the
// essential crawl/JS window, later essential items defer with
// the essential-window reason; fingerprint core past its
// window defers with the fingerprint reason.
func TestEssentialWindowBoundsLaneB(t *testing.T) {
	b := New("discover", time.Hour, 50*time.Millisecond)
	b.EssentialCap = 60 * time.Millisecond
	if !b.Allow("katana") {
		t.Fatal("first essential item must run")
	}
	if !b.Allow("whatweb") {
		t.Fatal("first fingerprint item must run")
	}
	time.Sleep(80 * time.Millisecond)
	if b.Allow("cariddi") {
		t.Fatal("essential item past essential window must defer")
	}
	if r := b.SkipReasonFor("cariddi"); !strings.Contains(r, "budget-exhausted:discover/essential") {
		t.Fatalf("cariddi reason=%q want essential-window reason", r)
	}
	if b.Allow("tlsx") {
		t.Fatal("fingerprint item past fingerprint window must defer")
	}
	if r := b.SkipReasonFor("tlsx"); !strings.Contains(r, "budget-exhausted:discover/fingerprint") {
		t.Fatalf("tlsx reason=%q want fingerprint-window reason", r)
	}
}

// Lane B: optional tail may not spend the last quarter of
// the cap while essential surface is still pending (reserve),
// but once essential surface has started, optional items use
// the full cap.
func TestOptionalReserveLaneB(t *testing.T) {
	b := New("discover", 400*time.Millisecond, time.Hour)
	b.EssentialCap = time.Hour
	time.Sleep(320 * time.Millisecond) // past 3/4 reserve (300ms), inside cap; wide margin for loaded CI
	// Lane L: uncover is key recon (reserve-exempt); cewl is
	// the optional-tail item this reserve rule still defers.
	if b.Allow("cewl") {
		t.Fatal("optional item past reserve point with essential pending must defer")
	}
	if r := b.SkipReasonFor("cewl"); !strings.Contains(r, "budget-reserved:discover") {
		t.Fatalf("cewl reason=%q want budget-reserved:discover", r)
	}
	if !b.Allow("katana") {
		t.Fatal("essential item must run")
	}
	// Essential started: optional inside cap runs again.
	if !b.Allow("cloudlist") {
		t.Fatal("optional item inside cap after essential started must run")
	}
}
