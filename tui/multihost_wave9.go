package tui

// Wave9 Phase 5 TUI per-subdomain progress grid wrapper.

import "shikari/discovery"

// RenderSubdomainGrid renders every live in-scope subdomain's
// hunt progress (priority, mode, budget, state) with
// out-of-scope hosts listed as never tested.
func RenderSubdomainGrid(plan discovery.MultiHostPlan, progress map[string]string) []string {
	return discovery.RenderMultiHostGrid(plan, progress)
}
