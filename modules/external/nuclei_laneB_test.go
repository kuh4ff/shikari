package external

// laneB 20261222: nuclei sampled-coverage collapse regression
// tests. Live proofs: 0.148 shard 727 of 2138 runnable (1
// target, sev-high, timeout, done=0); 0.149 shard 24 of 10414
// runnable / 14507 raw (30 targets, sev-low relaxed to all
// severities, est_req 35x30=1050, 180s clean, loop broke).

import (
	"fmt"
	"testing"
	"time"

	"shikari/core/strategy"
	"shikari/discovery"
)

// Target cap: roots + scored endpoints fill to 6 total, so the
// shard budget is divided by 6, not 30.
func TestLaneBNucleiTargetCap(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "https://muse.ai/", Path: "/"},
	}}
	for i := 0; i < 40; i++ {
		inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
			URL:  fmt.Sprintf("https://muse.ai/api/ep%d?id=1", i),
			Path: fmt.Sprintf("/api/ep%d", i), Kind: "api",
			Params: []string{"id"},
		})
	}
	got := NucleiTargets(inv)
	if len(got) != 6 {
		t.Fatalf("targets=%d %v, want 6 (1 root + 5 scored endpoints)", len(got), got)
	}
	if got[0] != "https://muse.ai" {
		t.Fatalf("root must stay first: %v", got)
	}
	// Budget consequence at 5/s, 300s: 125 cost vs 25 at 30.
	if b := nucleiShardCostBudget(5, 5*time.Minute, len(got), 1); b != 125 {
		t.Fatalf("shard budget=%d, want 125", b)
	}
}

// Relax trigger: ratio-nominal and critical-pool-excluded both
// widen; a critical-inclusive or healthy filter does not.
func TestLaneBNucleiNeedsRelax(t *testing.T) {
	// 0.149 sev-low: 464 of 14507.
	led := &nucleiLedger{RawTotal: 14507, Total: 464,
		FilterReasons: map[string]int{"severity:critical": 2020}}
	if !nucleiNeedsRelax(led, nucleiTemplateFilter{Severity: "low"}) {
		t.Fatal("sev-low 464/14507 must relax")
	}
	// 0.148 sev-high: ratio healthy (14.7%) but critical pool
	// 2020 >= half of 2138 runnable.
	led = &nucleiLedger{RawTotal: 14507, Total: 2138,
		FilterReasons: map[string]int{"severity:critical": 2020}}
	if !nucleiNeedsRelax(led, nucleiTemplateFilter{Severity: "high"}) {
		t.Fatal("sev-high excluding 2020 critical must relax to critical,high")
	}
	// critical,high universe ~4158: no further relax.
	led = &nucleiLedger{RawTotal: 14507, Total: 4158,
		FilterReasons: map[string]int{"severity:info": 4025}}
	if nucleiNeedsRelax(led, nucleiTemplateFilter{Severity: "critical,high"}) {
		t.Fatal("critical,high must not relax further")
	}
	// No severity filter: nothing to widen.
	if nucleiNeedsRelax(led, nucleiTemplateFilter{}) {
		t.Fatal("unfiltered must not relax")
	}
}

// csv severity filter: critical and high runnable, others not;
// argv pick maps to the csv nuclei accepts.
func TestLaneBNucleiCriticalHighFilter(t *testing.T) {
	f := nucleiTemplateFilter{Severity: "critical,high"}
	for sev, want := range map[string]bool{
		"critical": true, "high": true, "medium": false,
		"low": false, "info": false, "": true, // unknown kept
	} {
		m := nucleiTemplateMeta{Severity: sev, Protocols: []string{"http"}}
		if got := m.runnableUnder(f); got != want {
			t.Fatalf("sev %q runnable=%v want %v", sev, got, want)
		}
	}
	if got := nucleiSeverity("sev-critical-high"); got != "critical,high" {
		t.Fatalf("pick maps to %q", got)
	}
	strat := &strategy.Strategy{Picks: map[string]string{
		"severity": "sev-low", "tags": "tag-exposure"}}
	cp := stratWithSeverityPick(strat, "sev-critical-high")
	if cp.Picks["severity"] != "sev-critical-high" || cp.Picks["tags"] != "" {
		t.Fatalf("widened picks %v", cp.Picks)
	}
	if strat.Picks["severity"] != "sev-low" {
		t.Fatal("original strategy mutated")
	}
}

// Loop budget: shards split the lane timeout; under a minute
// remaining stops the loop. First shard (safety 0.5) dispatches
// ~half the budget, leaving room for a second clean shard -
// the old timeout/2 break after a 0.75-priced shard never did.
func TestLaneBNucleiLoopBudget(t *testing.T) {
	timeout := 5 * time.Minute
	if b, ok := nucleiLoopBudget(0, timeout); !ok || b != timeout {
		t.Fatalf("start budget=%s ok=%v", b, ok)
	}
	// 0.149 shard took 180s; remaining 120s still runs shard 2.
	if b, ok := nucleiLoopBudget(180*time.Second, timeout); !ok || b != 120*time.Second {
		t.Fatalf("after 180s budget=%s ok=%v, want 120s/true", b, ok)
	}
	if _, ok := nucleiLoopBudget(250*time.Second, timeout); ok {
		t.Fatal("50s remaining must stop the loop")
	}
	if _, ok := nucleiLoopBudget(400*time.Second, timeout); ok {
		t.Fatal("over-budget must stop the loop")
	}
}
