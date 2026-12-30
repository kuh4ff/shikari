package tui

// Wave9 Phase 3 TUI chain visualisation: selected chains as
// entry -[assets]-> hop(hunter) -> impact with per-arrow counts
// and honest blocked/score state. Same grammar as `shikari
// chains` CLI (core/hunters.RenderChainPlan). Hypothesised
// chains are next moves, never findings.

import (
	"fmt"
	"strings"

	"shikari/core/hunters"
)

// RenderChainLines renders the chain graph pane lines for a
// store state (asset predicates + tech + sessions).
func RenderChainLines(state hunters.StoreState) []string {
	plans := hunters.PlanChains(state)
	lines := hunters.RenderChainPlan(plans)
	// NEXT146 K2 band: PlanBudget production consumer yahi
	// hai (hunt_flow ChainLines) + chains CLI.
	lines = append(lines, hunters.PlanBudgetLine(plans))
	// NEXT145 K2 band: SignalPacks production caller yahi
	// hai (hunt_flow ChainLines). Offer sirf dikhta hai --
	// install 0, approval lazmi, size unknown ho to named.
	for _, pack := range hunters.SignalPacks(state) {
		size := pack.SizeNote
		if size == "" {
			size = "size unknown - shown at install plan"
		}
		lines = append(lines, fmt.Sprintf("signal-pack offer %s: tools %s -- %s (approval required, install 0; %s)",
			pack.Signal, strings.Join(pack.Tools, ","), pack.Reason, size))
	}
	return lines
}

// RenderLaneStrip renders F1-F6 lane queue counts from an
// execution (parallel lanes + backpressure visibility).
func RenderLaneStrip(laneCounts map[string]int) []string {
	lines := []string{"lanes (queued hops per family):"}
	for _, f := range hunters.Families {
		lines = append(lines, f+": "+wave9Itoa(laneCounts[f]))
	}
	return lines
}

func wave9Itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		return "-" + string(b)
	}
	return string(b)
}
