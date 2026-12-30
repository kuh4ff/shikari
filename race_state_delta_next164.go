package main

// NEXT164: race state-delta pul — core/race engine ke
// nateeje hunt pipeline (cell ledger + hypothesis closure)
// me judte hain. Pehle hunt h08 sirf last-byte variance
// dekhta tha (status/body farq) aur core/race ka pre/post
// state-delta verdict races.jsonl me band reh jaata tha:
// race candidate status-code par khada tha, asal state
// badlav par nahi, aur state-delta clean kabhi hypothesis
// band nahi kar sakta tha.
//
// Honesty contract:
//   - Verdict string par bharosa 0: har round ka applied
//     pre/post state se dobara gin-te hain (count:
//     post-pre, debit: pre-post). State unreadable ya
//     applied mismatch = inconclusive round, jeet nahi.
//   - race-won (applied >= 2, state reads OK) = candidate
//     cell, confirmed NAHI (twin/validate + benign
//     single-send control baki named). ControlOK sirf tab
//     jab ek race-lost round (applied == 1, server ne
//     serialise kiya) benign control ki tarah maujood ho.
//   - Saare round race-lost + inconclusive 0 =
//     proven-clean: invariant (double-apply nahi hoga)
//     asal me test hua, variance-clean se alag daava.
//   - Endpoint bina record = cell 0, endpoint ghada nahi
//     (purane races.jsonl NEXT164 se pehle ke hain).
//   - Distinct = endpoint+operation; rounds ek hi cell me
//     aggregate, round gin-ti finding gin-ti nahi.

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"shikari/core"
	"shikari/core/race"
)

// raceRoundClass ek round ko state se dobara classify karta
// hai: "won" | "lost" | "inconclusive".
func raceRoundClass(rec race.RaceRecord) string {
	if rec.PreState == nil || rec.PostState == nil ||
		!rec.PreState.OK || !rec.PostState.OK {
		return "inconclusive"
	}
	applied := rec.PostState.Value - rec.PreState.Value
	if rec.StateMode == "debit" {
		applied = rec.PreState.Value - rec.PostState.Value
	}
	// Record ka Applied dobara gine hue se mel khaye tabhi
	// saboot hai; purane record (StateMode khaali) count
	// mode se gine jaate hain, jo engine ka default tha.
	if math.Abs(applied-rec.Applied) > 1e-9 {
		return "inconclusive"
	}
	switch {
	case applied >= 2:
		return "won"
	case applied == 1:
		return "lost"
	default:
		return "inconclusive"
	}
}

type raceAgg struct {
	endpoint, operation, stateField, stateMode, mode string
	rounds, won, lost, inconclusive                  int
	sent                                             int
	bestPre, bestPost, bestApplied                   float64
	hasBest                                          bool
	statuses                                         map[int]bool
}

// raceStateDeltaCells records ko distinct endpoint+operation
// cells me badalta hai. Dusra return: endpoint-bina skip
// hue records ki gin-ti (named gap, chhupa nahi).
func raceStateDeltaCells(records []race.RaceRecord) ([]core.CellRecord, int) {
	aggs := map[string]*raceAgg{}
	var order []string
	skipped := 0
	for _, rec := range records {
		endpoint := strings.TrimSpace(rec.Endpoint)
		if i := strings.Index(endpoint, "?"); i >= 0 {
			endpoint = endpoint[:i]
		}
		if endpoint == "" {
			skipped++
			continue
		}
		key := endpoint + "\x00" + rec.Operation
		a, ok := aggs[key]
		if !ok {
			a = &raceAgg{endpoint: endpoint, operation: rec.Operation,
				stateField: rec.StateField, stateMode: rec.StateMode,
				mode: rec.Mode, statuses: map[int]bool{}}
			aggs[key] = a
			order = append(order, key)
		}
		a.rounds++
		sent := rec.Sent
		if sent <= 0 {
			sent = rec.Burst
		}
		a.sent += sent
		for _, r := range rec.Results {
			if r.Status > 0 {
				a.statuses[r.Status] = true
			}
		}
		switch raceRoundClass(rec) {
		case "won":
			a.won++
			if !a.hasBest || rec.Applied > a.bestApplied {
				a.hasBest = true
				a.bestPre = rec.PreState.Value
				a.bestPost = rec.PostState.Value
				a.bestApplied = rec.Applied
			}
		case "lost":
			a.lost++
		default:
			a.inconclusive++
		}
	}
	sort.Strings(order)
	var cells []core.CellRecord
	for _, key := range order {
		a := aggs[key]
		cell := core.CellRecord{
			Endpoint: a.endpoint,
			Class:    "race",
			Method:   "state-delta",
			Runner:   "core-race",
			Probes:   a.sent,
		}
		var statuses []int
		for st := range a.statuses {
			statuses = append(statuses, st)
		}
		sort.Ints(statuses)
		stateName := a.stateField
		if stateName == "" {
			stateName = "(field unnamed, purana record)"
		}
		switch {
		case a.won > 0:
			cell.Verdict = core.CellCandidate
			// Benign control: race-lost round = wahi burst
			// serialise hua, applied exactly 1.
			cell.ControlOK = a.lost > 0
			cell.Signal = fmt.Sprintf(
				"state-delta race-won %d/%d round (operation %s, mode %s): state field %q (%s) pre %v -> post %v, applied %v (>=2, double-apply state se prove, status %v sirf dusra signal); race-lost control round %d, inconclusive %d; candidate hai confirmed nahi — twin/validate baki",
				a.won, a.rounds, a.operation, a.mode, stateName, a.stateMode,
				a.bestPre, a.bestPost, a.bestApplied, statuses, a.lost, a.inconclusive)
		case a.lost > 0 && a.inconclusive == 0:
			cell.Verdict = core.CellProvenClean
			cell.ControlOK = true
			cell.Signal = fmt.Sprintf(
				"state-delta invariant held %d/%d round (operation %s, mode %s): state field %q (%s) har round applied exactly 1 (server serialised burst, statuses %v); double-apply (applied >=2) dhoondha, mila nahi — daava sirf is operation/burst tak",
				a.lost, a.rounds, a.operation, a.mode, stateName, a.stateMode, statuses)
		default:
			cell.Verdict = core.CellDegraded
			cell.Reason = fmt.Sprintf(
				"state-delta inconclusive: %d round me won 0, lost %d, inconclusive %d (operation %s; state unreadable/applied mismatch/effect land hi nahi) — variance ya status se jeet/haar ka daava nahi",
				a.rounds, a.lost, a.inconclusive, a.operation)
		}
		if ok, _ := core.ValidCellRecord(cell); ok {
			cells = append(cells, cell)
		}
	}
	return cells, skipped
}

// loadRaceRecords runDir/race/races.jsonl padhta hai.
// File na ho to (nil, nil) — named gap caller report kare.
func loadRaceRecords(runDir string) ([]race.RaceRecord, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "race", "races.jsonl"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var records []race.RaceRecord
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec race.RaceRecord
		if json.Unmarshal([]byte(line), &rec) == nil {
			records = append(records, rec)
		}
	}
	return records, nil
}

// emitRaceStateDeltaCells hunt sink ko state-delta cells
// deta hai, ledger me pehle se maujood distinct cell
// dobara nahi (cmd race pehle hi file kar chuka ho to
// duplicate row 0; FoldCells waise bhi distinct gin-ta
// hai). Returns (emitted, records, skippedNoEndpoint, err).
func emitRaceStateDeltaCells(runDir string, onCell func(core.CellRecord)) (int, int, int, error) {
	if onCell == nil {
		return 0, 0, 0, nil
	}
	records, err := loadRaceRecords(runDir)
	if err != nil || len(records) == 0 {
		return 0, len(records), 0, err
	}
	cells, skipped := raceStateDeltaCells(records)
	existing, _, _, _ := core.ReadCellLedger(runDir)
	seen := map[string]bool{}
	for _, c := range existing {
		seen[c.CellKey()] = true
	}
	n := 0
	for _, cell := range cells {
		if seen[cell.CellKey()] {
			continue
		}
		onCell(cell)
		n++
	}
	return n, len(records), skipped, nil
}

// fileRaceStateDeltaCells standalone `shikari race` ke baad
// wahi cells runDir ke cell ledger me file karta hai, taaki
// agli hunt/closure ko state-delta saboot mile. Duplicate
// distinct cell dobara file nahi hota.
func fileRaceStateDeltaCells(runDir string) (int, int, error) {
	records, err := loadRaceRecords(runDir)
	if err != nil || len(records) == 0 {
		return 0, 0, err
	}
	cells, skipped := raceStateDeltaCells(records)
	existing, _, _, _ := core.ReadCellLedger(runDir)
	seen := map[string]bool{}
	for _, c := range existing {
		seen[c.CellKey()] = true
	}
	var fresh []core.CellRecord
	for _, cell := range cells {
		if !seen[cell.CellKey()] {
			fresh = append(fresh, cell)
		}
	}
	if len(fresh) == 0 {
		return 0, skipped, nil
	}
	n, err := core.AppendCellRecords(runDir, fresh)
	return n, skipped, err
}
