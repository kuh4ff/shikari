package main

// Cell ledger + hypothesis journal in the report bundle
// (NEXT124). The bundle headline now carries distinct-cell
// accounting: proven-clean (control-backed) vs candidate vs
// not-tested vs degraded, sum asserted fail-closed like the
// NEXT122 registry gate. A run dir without cells.jsonl renders
// the named not-tested gap -- absence of cell proof is stated,
// never implied clean, and never fails an old bundle.

import (
	"fmt"
	"strings"

	"shikari/core"
)

type cellBundleData struct {
	ledgerCommon // NEXT139: present/rows/previous/corrupt/chain/legacy
	Records      []core.CellRecord
	Summary      core.CellSummary
}

// loadCellBundle NEXT139 ke baad loadLedgerBundle ka hissa
// hai (epoch-sliced, ek source); ye wrapper purane caller
// ke liye hai.
func loadCellBundle(runDir string) cellBundleData {
	return loadLedgerBundle(runDir).Cells
}

// assertCellBundle is the fail-closed cell gate: when a cell
// ledger is present its accounting must judna (distinct sum,
// zero empty reasons, control-backed clean) and its hash chain
// must verify. Absent ledger is a named gap in the section,
// not a generation failure (pre-NEXT124 run dirs stay valid).
func assertCellBundle(m *bundleModel) error {
	d := m.Cells
	if !d.Present {
		return nil
	}
	if err := core.AssertCellAccounting(d.Records); err != nil {
		return fmt.Errorf("bundle cell assertion: %w", err)
	}
	if !d.ChainOK {
		return fmt.Errorf("bundle cell assertion: %s", d.ChainNote)
	}
	if d.Corrupt > 0 {
		return fmt.Errorf("bundle cell assertion: %d corrupt cell line(s) in cells.jsonl", d.Corrupt)
	}
	return nil
}

// cellSectionMD renders the cell + hypothesis hisaab.
func cellSectionMD(m *bundleModel) string {
	d := m.Cells
	var b strings.Builder
	b.WriteString("## Cell ledger -- endpoint x class x method negative proof (NEXT124)\n\n")
	if !d.Present {
		b.WriteString("- cells: not-tested -- no cell ledger records (cells.jsonl absent or empty); per-cell negative proof not recorded for this run. \"Nahi mila\" yahan counted proof nahi hai.\n")
	} else {
		s := d.Summary
		fmt.Fprintf(&b, "- Distinct cells: %d = %d proven-clean (benign control answered, probes sent, no signal) + %d candidate (signal named, NOT confirmed) + %d not-tested (reason named) + %d degraded (reason named). Empty-reason cells: %d. Probes behind folded cells: %d. Hash chain: %s.\n",
			s.Total, s.ProvenClean, s.Candidate, s.NotTested, s.Degraded, s.EmptyReason, s.Probes,
			map[bool]string{true: "verified", false: "BROKEN"}[d.ChainOK])
		b.WriteString("- Proven-clean matlab method chala, control sahi jawab diya, signal nahi aaya -- degraded-empty kabhi clean nahi ginna. Candidate != confirmed.\n")
		for _, line := range core.CellLedgerLines(d.Records) {
			b.WriteString("- " + redactBundleText(line) + "\n")
		}
	}
	// NEXT139: hypothesis hisaab alag section me hai
	// (hypothesisSectionMD) -- do jagah gin-ti drift karegi.
	b.WriteString(ledgerPrevLine(d.ledgerCommon, "distinct cell"))
	b.WriteString("\n")
	return b.String()
}
