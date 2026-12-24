// Brain v2 Phase C C4 — strategy event emission (§7.1/§8 C4).
//
// TestStrategyEventEmission pins the wiring itself, not just
// the constructors: selectStrategy emits strategy_selected at
// Select time, recordRunnerOutcome emits strategy_outcome at
// record time, and recordValidateFeedback emits the
// validate-time outcome — all into the process-wide emitter.
// A helper-only test would still pass if a call site were
// deleted; this test reads the events.jsonl the call sites
// wrote. The baseline (nil engine) emits nothing.
package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/strategy"
	"shikari/tools"
)

func TestStrategyEventEmission(t *testing.T) {
	dir := t.TempDir()
	e, err := events.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	events.SetCurrent(e)
	events.SetStep("hunt")
	defer func() { _ = e.Close(); events.SetCurrent(nil) }()

	profs, err := tools.LoadStrategyProfiles()
	if err != nil {
		t.Fatalf("LoadStrategyProfiles: %v", err)
	}
	approvals := map[string]bool{}
	for gate := range tools.KnownApproveValues {
		approvals[gate] = true
	}
	eng, err := strategy.NewEngine(profs, nil, approvals, "", 3)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	strat, ctx := selectStrategy(eng, "emit-1", "hostinger.com", "e-commerce", "nuclei", "hunt", 0)
	if strat == nil {
		t.Fatal("selectStrategy must select a nuclei strategy")
	}
	recordRunnerOutcome(dir, eng, strat, ctx, "empty")

	// The validate-time outcome: a tagged candidate confirmed
	// at validate emits a second strategy_outcome.
	cd := core.Candidate{
		ID: "c1", Module: "nuclei", Title: "t", URL: "https://example.test/",
		StrategyKey: strat.Key(), StrategyTool: "nuclei",
		StrategyVariants: append([]string{}, strat.Variants...),
	}
	recordValidateFeedback(dir, cd, "confirmed")

	// The baseline emits nothing: a nil engine selects no
	// strategy and records no outcome.
	before := readEventsFile(t, dir)
	nilStrat, nilCtx := selectStrategy(nil, "emit-1", "hostinger.com", "e-commerce", "nuclei", "hunt", 0)
	if nilStrat != nil {
		t.Fatal("nil engine must select nothing")
	}
	recordRunnerOutcome(dir, nil, nilStrat, nilCtx, "empty")
	after := readEventsFile(t, dir)
	if after != before {
		t.Fatalf("baseline must emit no strategy events:\nbefore %q\nafter %q", before, after)
	}

	lines := strings.Split(strings.TrimSpace(before), "\n")
	var selected, outcomes []string
	for _, ln := range lines {
		if strings.Contains(ln, `"type":"strategy_selected"`) {
			selected = append(selected, ln)
		}
		if strings.Contains(ln, `"type":"strategy_outcome"`) {
			outcomes = append(outcomes, ln)
		}
	}
	if len(selected) != 1 {
		t.Fatalf("want exactly 1 strategy_selected, got %d:\n%s", len(selected), before)
	}
	if !strings.Contains(selected[0], `"item":"nuclei"`) || !strings.Contains(selected[0], "budget 1/3") {
		t.Fatalf("selected event must name nuclei with budget 1/3:\n%s", selected[0])
	}
	if len(outcomes) != 2 {
		t.Fatalf("want exactly 2 strategy_outcome (tool-time + validate), got %d:\n%s", len(outcomes), before)
	}
	// Lane C run-2 reason threading: tool-time outcome is honest
	// degraded empty-unproven (raw/parser not proven), never fake empty.
	if !strings.Contains(outcomes[0], `"verdict":"degraded"`) || !strings.Contains(outcomes[0], "empty-unproven") {
		t.Fatalf("tool-time outcome must be degraded empty-unproven:\n%s", outcomes[0])
	}
	if !strings.Contains(outcomes[1], `"verdict":"confirmed"`) {
		t.Fatalf("validate-time outcome must be confirmed:\n%s", outcomes[1])
	}
}

func readEventsFile(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, events.FileName))
	if err != nil {
		t.Fatalf("read events: %v", err)
	}
	return string(data)
}
