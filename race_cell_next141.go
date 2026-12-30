package main

// NEXT141 (b5): race cell emit hunt h08 case me. Variance
// seema sach: proven-clean signal me invariant NOT tested
// saaf, ControlOK sirf saare 5 ek hi 2xx par (batch khud
// apna control), extra control request 0. Race hypothesis
// is cell se kabhi falsified nahi (hypothesis close me band).

import (
	"fmt"
	"sort"
	"strings"

	"shikari/core"
	h08 "shikari/modules/h08_race"
)

func raceCellBase(url string) core.CellRecord {
	endpoint := url
	if i := strings.Index(endpoint, "?"); i >= 0 {
		endpoint = endpoint[:i]
	}
	return core.CellRecord{Endpoint: endpoint, Class: "race",
		Method: "last-byte-variance", Runner: "h08-race"}
}

// raceCellFor ek batch natije se cell banata hai.
func raceCellFor(url string, res *h08.Result, err error) core.CellRecord {
	cell := raceCellBase(url)
	if err != nil || res == nil {
		cell.Verdict = core.CellDegraded
		why := "race Send error"
		if err != nil {
			why += ": " + core.Redact(err.Error())
		}
		cell.Reason = why
		return cell
	}
	statusSet := map[int]bool{}
	for _, st := range res.Statuses {
		statusSet[st] = true
	}
	var statuses []int
	for st := range statusSet {
		statuses = append(statuses, st)
	}
	sort.Ints(statuses)
	cell.Probes = res.Count
	switch {
	case res.Inconclusive:
		cell.Verdict = core.CellDegraded
		cell.Reason = fmt.Sprintf("inconclusive batch: statuses %v (error status/unreadable); variance saboot nahi", statuses)
	case res.NormalisedDiffer || len(statusSet) > 1:
		cell.Verdict = core.CellCandidate
		cell.ControlOK = len(statusSet) == 1 && res.Statuses[0] >= 200 && res.Statuses[0] < 300
		if cell.ControlOK {
			cell.ControlStatus = res.Statuses[0]
		}
		cell.Signal = fmt.Sprintf("variance in %d concurrent GET, statuses %v; invariant not proven, state-delta confirm baki; candidate confirmed nahi",
			res.Count, statuses)
	default:
		// Variance 0: clean tabhi jab saare 5 ek hi 2xx.
		if len(statusSet) == 1 && len(res.Statuses) > 0 &&
			res.Statuses[0] >= 200 && res.Statuses[0] < 300 {
			cell.Verdict = core.CellProvenClean
			cell.ControlOK = true
			cell.ControlStatus = res.Statuses[0]
			cell.Signal = fmt.Sprintf("no variance in %d concurrent GET (batch khud apna control, saare status HTTP %d); state invariant NOT tested by this method",
				res.Count, res.Statuses[0])
		} else {
			cell.Verdict = core.CellDegraded
			cell.Reason = fmt.Sprintf("no variance par status set %v ek hi 2xx nahi; batch control saboot nahi, clean daava nahi", statuses)
		}
	}
	return cell
}

// emitRaceNotTested har known target par not-tested cell,
// wajah verbatim, ran 0. Target list na ho to 0 + caller
// named gap report karega, endpoint ghada nahi jaata.
func emitRaceNotTested(urls []string, reason string, onCell func(core.CellRecord)) int {
	if onCell == nil {
		return 0
	}
	n := 0
	for _, u := range urls {
		cell := raceCellBase(u)
		cell.Verdict = core.CellNotTested
		cell.Reason = reason
		if ok, _ := core.ValidCellRecord(cell); ok {
			onCell(cell)
			n++
		}
	}
	return n
}

// emitRaceCell validated cell sink ko deta hai.
func emitRaceCell(url string, res *h08.Result, err error, onCell func(core.CellRecord)) {
	if onCell == nil {
		return
	}
	cell := raceCellFor(url, res, err)
	if ok, _ := core.ValidCellRecord(cell); ok {
		onCell(cell)
	}
}
