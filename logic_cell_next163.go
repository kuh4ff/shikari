package main

// NEXT163: business-logic cell producer — the missing pul
// between hunt h05 (HAR transition model) and planner logic
// hypotheses. Before this, h05 candidates existed but no cell
// ever reached the ledger: hypothesis closure said "logic cell
// producer named baki, cell saboot 0" and cellClassFamily had
// no business-logic mapping at all.
//
// Honesty contract: a HAR trace observation is NOT a live
// probe. Probes stays 0, verdict is never proven-clean (a
// legal transition seen in a trace does not prove step-skip
// is rejected) and never candidate (candidate needs probes
// sent). Every distinct transition emits one not-tested cell
// whose Reason carries the actual observation (illegal =
// model-gap vs bypass unknown; legal = benign-control
// observation) plus the named next step: approve-gated
// own-account step-skip replay via core/flow R3, which hunt
// does not wire yet. Distinct = flow+from+to, deduped here
// even if observations repeat.

import (
	"fmt"
	"strings"

	"shikari/core"
	h05 "shikari/modules/h05_flow"
)

// logicCellsFor turns distinct trace observations into ledger
// cells, one per distinct flow+transition.
func logicCellsFor(obs []h05.TraceObservation) []core.CellRecord {
	var cells []core.CellRecord
	seen := map[string]bool{}
	for _, o := range obs {
		endpoint := strings.TrimSpace(o.URL)
		if endpoint == "" {
			continue // no endpoint, no invented cell
		}
		key := o.Flow + "|" + o.From + "->" + o.To + "|" + endpoint
		if seen[key] {
			continue
		}
		seen[key] = true
		cell := core.CellRecord{
			Endpoint: endpoint,
			Class:    "business-logic",
			Method:   "har-transition-model",
			Runner:   "h05-flow",
			Verdict:  core.CellNotTested,
			Probes:   0,
		}
		if o.Legal {
			cell.Reason = fmt.Sprintf("HAR trace me legal transition %s->%s (%s) %d baar observed — benign-control observation hai, proven-clean nahi; step-skip/out-of-order replay untested (core/flow R3 approve-gated own-account replay hunt me wired nahi, named baki)",
				o.From, o.To, o.Flow, o.Count)
		} else {
			cell.Reason = fmt.Sprintf("HAR trace me illegal transition %s->%s (%s) %d baar observed — model-gap vs bypass unknown, Low lead hi hai; live step-skip replay 0 bheja (core/flow R3 approve-gated own-account replay hunt me wired nahi, named baki), isliye candidate/confirmed nahi",
				o.From, o.To, o.Flow, o.Count)
		}
		if ok, _ := core.ValidCellRecord(cell); ok {
			cells = append(cells, cell)
		}
	}
	return cells
}

// emitLogicCells sends validated logic cells to the hunt cell
// sink and returns how many landed.
func emitLogicCells(obs []h05.TraceObservation, onCell func(core.CellRecord)) int {
	if onCell == nil {
		return 0
	}
	cells := logicCellsFor(obs)
	for _, cell := range cells {
		onCell(cell)
	}
	return len(cells)
}
