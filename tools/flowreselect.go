package tools

// Mid-hunt flow re-selection (lane D, 19 Dec 2026).
//
// Hunt-start selection cannot see facts the hunt itself
// discovers: naabu open ports, a candidate class, a staged
// file, OAST readiness, tech fingerprint. Execution routing
// therefore lets signal-pending tools run, but nothing ever
// re-ran SelectFlows when the surface grew -- a flow that
// skipped at hunt start for "signal-absent:port.open" stayed
// skipped in the ledger even after ports were known.
//
// ReselectFlows is the pure half: previous decisions + new
// signals in, full new decisions + the delta out. The hunt
// wiring (flow_routing_reselect.go) owns ledger/plan/stamps.
// Invariants:
//   - every flow still gets exactly one decision;
//   - newlySelected is only flows that flipped false->true
//     and have not already run -- already-ran flows are
//     deduped by name, never re-queued;
//   - a flow selected before and still selected is not
//     "new": its stamp was already queued at hunt start;
//   - deselection is reported, not hidden: if a signal was
//     retracted, the change names it (the execution plan
//     rebuild then withholds only hard-gated launches, same
//     asymmetric safety as hunt-start routing);
//   - approvals are re-checked on every re-selection: a new
//     signal never grants an approve class.

import (
	"sort"
	"strconv"
	"strings"
)

// FlowReselectChange is one flow whose selection outcome or
// queue eligibility changed between two selections.
type FlowReselectChange struct {
	Tool           string
	FlowID         string
	Kind           string // newly-selected | deselected | already-ran-dedup
	WasSelected    bool
	NowSelected    bool
	DecisionReason string // reselect:<trigger>;<decision reason>
}

// NewFlowSignals returns signal ids that are new or gained
// confidence between two signal sets, sorted. This is the
// trigger evidence a re-selection journal line should name:
// "surface grew by port.open, candidate:xss", not a bare
// "re-ran selection".
func NewFlowSignals(prev, curr FlowSignals) []string {
	var out []string
	for sig, conf := range curr {
		if old, ok := prev[sig]; !ok || conf > old {
			out = append(out, sig)
		}
	}
	sort.Strings(out)
	return out
}

// MergeFlowSignals unions two signal sets keeping the higher
// confidence per signal. Mid-hunt signals accumulate: a fact
// observed once (open port, candidate) does not un-happen
// because a later inventory snapshot omitted it.
func MergeFlowSignals(a, b FlowSignals) FlowSignals {
	out := FlowSignals{}
	for sig, conf := range a {
		out[sig] = conf
	}
	for sig, conf := range b {
		if conf > out[sig] {
			out[sig] = conf
		}
	}
	return out
}

// ReselectFlows re-runs deterministic selection with the new
// signal set and diffs it against the previous decisions.
// trigger names what grew ("post-modules", "pre-external",
// "surface:port.open"); it is carried into every change's
// DecisionReason for the journal. ranBefore marks flows that
// already executed in this hunt: they keep their decision
// row but are never returned in newlySelected.
func ReselectFlows(reg *FlowRegistry, prev []FlowDecision, signals FlowSignals, opts SelectOptions, ranBefore map[string]bool, trigger string) (decisions []FlowDecision, newlySelected []FlowDecision, changes []FlowReselectChange) {
	if trigger == "" {
		trigger = "unspecified"
	}
	if opts.RanBefore == nil {
		opts.RanBefore = ranBefore
	}
	decisions = SelectFlows(reg, signals, opts)
	was := map[string]bool{}
	for _, d := range prev {
		was[d.Flow.ID] = d.Selected
	}
	for _, d := range decisions {
		wasSelected := was[d.Flow.ID]
		reason := "reselect:" + trigger + ";" + d.Reason
		switch {
		case d.Selected && !wasSelected && ranBefore[d.Flow.ID]:
			changes = append(changes, FlowReselectChange{
				Tool: d.Tool, FlowID: d.Flow.ID, Kind: "already-ran-dedup",
				WasSelected: wasSelected, NowSelected: true,
				DecisionReason: reason + ";already-ran",
			})
		case d.Selected && !wasSelected:
			nd := d
			nd.Reason = reason
			newlySelected = append(newlySelected, nd)
			changes = append(changes, FlowReselectChange{
				Tool: d.Tool, FlowID: d.Flow.ID, Kind: "newly-selected",
				WasSelected: false, NowSelected: true,
				DecisionReason: reason,
			})
		case !d.Selected && wasSelected:
			changes = append(changes, FlowReselectChange{
				Tool: d.Tool, FlowID: d.Flow.ID, Kind: "deselected",
				WasSelected: true, NowSelected: false,
				DecisionReason: reason,
			})
		}
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].FlowID < changes[j].FlowID })
	return decisions, newlySelected, changes
}

// ReselectTriggerFromSignals builds a trigger string naming
// the signals that grew, capped so a journal line stays
// readable: "surface:port.open,candidate:xss+3more".
func ReselectTriggerFromSignals(newSignals []string) string {
	if len(newSignals) == 0 {
		return "surface:no-new-signals"
	}
	shown := newSignals
	suffix := ""
	if len(shown) > 4 {
		suffix = "+" + strconv.Itoa(len(shown)-4) + "more"
		shown = shown[:4]
	}
	return "surface:" + strings.Join(shown, ",") + suffix
}
