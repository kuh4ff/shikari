// ApplyFragments appends a selected strategy's argv fragments to a
// runner's base argv (Brain v2 Phase C C2, DESIGN.md §4.2 H1/H2/H3).
// A nil strat (engine off / budget exhausted / no profile) returns
// the base argv unchanged — the §4.5 fallback, byte-identical.
// The logic lives in tools.ApplyFragments (discovery must call it
// too, and discovery cannot import core/strategy — the
// strategy -> store -> discovery import cycle); this is a thin
// wrapper over it.
package strategy

import "shikari/tools"

// ApplyFragments returns base + the strategy's fragments, after
// the safety filters in tools.ApplyFragments. It never mutates
// base or strat.
func ApplyFragments(base []string, strat *Strategy) []string {
	if strat == nil || len(strat.Fragments) == 0 {
		return base
	}
	return tools.ApplyFragments(base, strat.Fragments)
}

// ApplyFragmentsFor is ApplyFragments with the tool named
// explicitly (binary outside the args slice; NEXT125
// target-last insertion for sslscan/testssl).
func ApplyFragmentsFor(tool string, base []string, strat *Strategy) []string {
	if strat == nil || len(strat.Fragments) == 0 {
		return base
	}
	return tools.ApplyFragmentsFor(tool, base, strat.Fragments)
}

// ResolveWordlist resolves a wordlist filename to a path, or ""
// when none is found. Delegates to tools.ResolveWordlist (same
// cycle reason as ApplyFragments above).
func ResolveWordlist(name string) string {
	return tools.ResolveWordlist(name)
}
