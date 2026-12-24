package multiflow

// Batch-1 variant table assembly (Lane C executor+wire):
// AllVariants is the single job-driven table the hunt worklist
// runs -- pilot (nmap/naabu) + recon + scan. The recon/scan
// tables and their argv builders are owned by their own lanes
// (ReconVariants / ScanVariants / BuildReconArgv /
// BuildScanArgv in this package); this file only assembles
// them and provides the distinct-FlowID accounting the ledger
// and console quote. A duplicate FlowID across tables is a
// wiring bug (Worklist.byFlow would silently keep the last
// one), so DistinctFlowIDs names every dupe instead of letting
// the count lie.

import "sort"

// AllVariants returns pilot + recon + scan variants in that
// order. Callers that quote a job-driven count must use
// JobDrivenCount / DistinctFlowIDs, never len(AllVariants())
// alone: duplicates must not inflate the headline.
func AllVariants() []Variant {
	out := PilotVariants()
	out = append(out, ReconVariants()...)
	out = append(out, ScanVariants()...)
	return out
}

// DistinctFlowIDs counts distinct FlowIDs in a variant table
// and returns the sorted list of FlowIDs that appear more
// than once (empty when the table is clean). Empty FlowIDs
// count as one distinct id and are reported as a dupe named
// "<empty>" when repeated, so a malformed table cannot pass
// silently.
func DistinctFlowIDs(variants []Variant) (distinct int, dupes []string) {
	seen := map[string]int{}
	for _, v := range variants {
		seen[v.FlowID]++
	}
	distinct = len(seen)
	for id, n := range seen {
		if n > 1 {
			name := id
			if name == "" {
				name = "<empty>"
			}
			dupes = append(dupes, name)
		}
	}
	sort.Strings(dupes)
	return distinct, dupes
}

// JobDrivenCount is the distinct number of variants the
// worklist can actually schedule (pilot + recon + scan).
// Legacy accounting subtracts this from the seeded-flow
// denominator; it is a distinct count, deduped, never a raw
// table length.
func JobDrivenCount() int {
	distinct, _ := DistinctFlowIDs(AllVariants())
	return distinct
}
