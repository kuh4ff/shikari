package phasebudget

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/events"
)

// A1: cap resolution - default 12m, deep-discover raises,
// explicit flag wins, 25%-of-total binds when smaller, hunt
// keeps >=50% of a known total.
func TestDiscoverCapResolutionLaneD(t *testing.T) {
	if got := DiscoverCap(nil, 0); got != 12*time.Minute {
		t.Fatalf("default cap=%s want 12m", got)
	}
	if got := DiscoverCap([]string{"--deep-discover"}, 0); got != DeepDiscoverCap {
		t.Fatalf("deep cap=%s want %s", got, DeepDiscoverCap)
	}
	if got := DiscoverCap([]string{"--discover-cap-minutes=5"}, 0); got != 5*time.Minute {
		t.Fatalf("flag cap=%s want 5m", got)
	}
	if got := DiscoverCap(nil, 40*time.Minute); got != 10*time.Minute {
		t.Fatalf("25%% cap=%s want 10m", got)
	}
	if !HuntReserved(40*time.Minute, 12*time.Minute) {
		t.Fatal("hunt must keep >=50% after 12m discover of 40m total")
	}
	if HuntReserved(40*time.Minute, 33*time.Minute) {
		t.Fatal("33m discover of 40m total must NOT count as hunt-reserved")
	}
}

// A2/A3/A4: tiny discover budget - items past the cap are
// skipped budget-exhausted:discover, deferred list recorded,
// phase_budget_exceeded journalled, and the pipeline reaches
// hunt by the deadline (simulated: hunt start - run start <=
// budget + slack).
func TestPhaseBudgetDeferredLaneD(t *testing.T) {
	events.ResetProgress()
	dir := t.TempDir()
	em, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(em)
	defer func() {
		_ = em.Close()
		events.SetCurrent(nil)
		events.ResetProgress()
	}()

	runStart := time.Now()
	b := New("discover", 80*time.Millisecond, time.Hour)
	items := []string{"unfurl", "asnmap", "uncover", "cloudlist", "mapcidr"} // optional tail only: essential surface is exempt since Lane B run-2 (see phasebudget_laneB_test.go)
	var ran []string
	for _, item := range items {
		if b.Allow(item) {
			ran = append(ran, item)
			time.Sleep(40 * time.Millisecond) // each tool eats budget
		}
	}
	huntStart := time.Now() // pipeline proceeds to hunt here
	if huntStart.Sub(runStart) > 80*time.Millisecond+500*time.Millisecond {
		t.Fatalf("hunt start late: %s after run start", huntStart.Sub(runStart))
	}
	if len(ran) == 0 || len(ran) == len(items) {
		t.Fatalf("ran=%v want some run, some deferred", ran)
	}
	deferred := b.Deferred()
	if len(deferred) != len(items)-len(ran) {
		t.Fatalf("deferred=%v ran=%v", deferred, ran)
	}
	if !strings.Contains(b.SkipReason(), "budget-exhausted:discover") {
		t.Fatalf("skip reason=%q", b.SkipReason())
	}
	path, err := b.WriteDeferred(dir)
	if err != nil || path == "" {
		t.Fatalf("WriteDeferred path=%q err=%v", path, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "deferred-discover.json"))
	if err != nil || !strings.Contains(string(data), deferred[0]) {
		t.Fatalf("deferred file err=%v data=%s", err, data)
	}
	evs, err := events.ReadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	budgetEvents, skipped := 0, 0
	for _, ev := range evs {
		if ev.Type == events.TypePhaseBudgetExceeded {
			budgetEvents++
		}
		if ev.Type == events.TypePhase && ev.Verdict == "skipped" &&
			strings.Contains(ev.Detail, "budget-exhausted:discover") {
			skipped++
		}
	}
	if budgetEvents != 1 {
		t.Fatalf("phase_budget_exceeded events=%d want exactly 1", budgetEvents)
	}
	if skipped != len(deferred) {
		t.Fatalf("budget skipped events=%d want %d", skipped, len(deferred))
	}
}

// A1 fingerprint sub-cap: fingerprint tools defer after their
// own 3m-class bound even inside the phase cap.
func TestFingerprintSubCapLaneD(t *testing.T) {
	b := New("discover", time.Hour, 50*time.Millisecond)
	if !b.Allow("whatweb") {
		t.Fatal("first fingerprint tool must run")
	}
	time.Sleep(70 * time.Millisecond)
	if b.Allow("tlsx") {
		t.Fatal("fingerprint tool past sub-cap must defer")
	}
	if !b.Allow("gospider") {
		t.Fatal("non-fingerprint tool inside phase cap must still run")
	}
}
