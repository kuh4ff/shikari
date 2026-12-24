package main

// Lane A T1 (19 Dec 2026): outcome truth table. A discovery
// tool that produced surface is productive, a failure is
// error, degraded-empty is degraded -- none of them "empty".

import (
	"testing"

	"shikari/core/store"
	"shikari/discovery"
)

func TestToolStatusOutcomeLaneA(t *testing.T) {
	cases := []struct {
		name string
		st   discovery.ToolStatus
		want string
	}{
		{"katana-like parsed 527", discovery.ToolStatus{Tool: "katana", Found: true, Ran: true, Status: "ok", Funnel: discovery.Funnel{Parsed: 527}}, store.StrategyProductive},
		{"shodan-like failed exit 1", discovery.ToolStatus{Tool: "shodan", Found: true, Ran: true, Status: "failed", ExitCode: 1}, store.StrategyError},
		{"timeout", discovery.ToolStatus{Tool: "x", Found: true, Ran: true, Status: "timeout", ExitCode: -1}, store.StrategyError},
		{"degraded", discovery.ToolStatus{Tool: "hakrevdns", Found: true, Ran: true, Status: "degraded-empty"}, store.StrategyDegraded},
		{"sach khaali stdout>0 parsed 0", discovery.ToolStatus{Tool: "x", Found: true, Ran: true, Status: "ok", StdoutBytes: 120}, store.StrategyEmpty},
		{"skipped missing", discovery.ToolStatus{Tool: "x", Found: false, Ran: false, Status: "skipped"}, store.StrategySkipped},
		{"new items only", discovery.ToolStatus{Tool: "x", Found: true, Ran: true, Status: "ok", NewItems: 3}, store.StrategyProductive},
		{"partial harvest on failure", discovery.ToolStatus{Tool: "x", Found: true, Ran: true, Status: "failed", ExitCode: 1, Parsed: 5}, store.StrategyProductive},
		{"manual runner no status, parsed", discovery.ToolStatus{Tool: "favirecon", Found: true, Ran: true, Parsed: 2}, store.StrategyProductive},
		// Lane G: no status, no channel bytes, no proof =
		// degraded, never empty. Summary-verdict channel earns it.
		{"manual runner no status, unproven", discovery.ToolStatus{Tool: "favirecon", Found: true, Ran: true}, store.StrategyDegraded},
		{"manual runner summary verdict", discovery.ToolStatus{Tool: "favirecon", Found: true, Ran: true, OutputChannel: "summary"}, store.StrategyEmpty},
	}
	for _, c := range cases {
		if got := toolStatusOutcome(c.st); got != c.want {
			t.Errorf("%s: toolStatusOutcome = %q, want %q", c.name, got, c.want)
		}
	}
	// sliceOutcome / countOutcome: items>0 productive even on
	// failure; 0 items follows the status truth.
	failed := discovery.ToolStatus{Tool: "x", Found: true, Ran: true, Status: "failed", ExitCode: 1}
	if got := sliceOutcome([]string{"a"}, failed); got != store.StrategyProductive {
		t.Errorf("slice partial: %q, want productive", got)
	}
	if got := sliceOutcome(nil, failed); got != store.StrategyError {
		t.Errorf("slice failed empty: %q, want error", got)
	}
	deg := discovery.ToolStatus{Tool: "x", Found: true, Ran: true, Status: "degraded-empty"}
	if got := sliceOutcome(nil, deg); got != store.StrategyDegraded {
		t.Errorf("slice degraded: %q, want degraded", got)
	}
	if got := countOutcome(3, failed); got != store.StrategyProductive {
		t.Errorf("count partial: %q, want productive", got)
	}
	if got := countOutcome(0, failed); got != store.StrategyError {
		t.Errorf("count failed: %q, want error", got)
	}
	// Reason funnel: never bare "skipped", never "" for a skip.
	if r := normalizeOutcomeReason(store.StrategySkipped, ""); r != "blocked:unspecified-reason" {
		t.Errorf("skip no reason = %q", r)
	}
	if r := normalizeOutcomeReason(store.StrategySkipped, "skipped"); r == "skipped" || r == "" {
		t.Errorf("skip tautology reason = %q", r)
	}
}
