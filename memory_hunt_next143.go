package main

// NEXT143 Seam D hunt wire: hypothesis block ke baad,
// computeBudgetPlan se PEHLE. TargetType hypothesis samay par
// uplabdh nahi (classifyHuntTarget hypothesis block ke baad
// aata hai) — isliye engine memory named-off hai, khaali
// TargetType se LookupStrategyAged chalana 0. Sirf pattern
// re-rank chalta hai (target type nahi chahiye), payoff band
// ke andar. Store hunt ke apne DefaultPath se khulta hai,
// explicit close (defer nahi), pichli ledger.jsonl padhi
// jaati hai; store/ledger fail par memory named-off, fixed
// payoff order, hunt fail nahi, chup bhi nahi.
// Endpoint/pattern-star deferral named-baki hai (engine-star
// deferral bhi named-off wave me lagu nahi, gin-ti named).

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/planner"
	"shikari/core/store"
)

// applyHuntMemory143 hyps ko pattern-memory se band-ke-andar
// re-rank karta hai aur memory haal ki named line deta hai
// (console + hypotheses.jsonl journal dono ke liye).
func applyHuntMemory143(runDir string, hyps []planner.Hypothesis) ([]planner.Hypothesis, string) {
	note := "memory off: target type hypothesis samay par uplabdh nahi (classifyHuntTarget hypothesis block ke baad aata hai; khaali TargetType se Lookup 0) — sirf pattern re-rank band ke andar"
	// Store kholo + ledger padho: engine memory ka saaman
	// maujud hai ya nahi, ye named rahe; Lookup nahi chalega.
	st, err := store.Open(store.DefaultPath(runDir))
	if err != nil {
		note += fmt.Sprintf("; store open fail (%s) — memory named-off, fixed payoff order", core.Redact(err.Error()))
	} else {
		ledger, lerr := planner.ReadLedger(filepath.Join(runDir, "ledger.jsonl"))
		if lerr != nil {
			note += fmt.Sprintf("; ledger read fail (%s) — memory named-off", core.Redact(lerr.Error()))
		} else {
			note += fmt.Sprintf("; store khula, pichli ledger %d row padhi (engine boost/deferral named-off wave me lagu nahi)", len(ledger))
		}
		// Explicit close, defer nahi (store.Close idempotent nahi).
		if cerr := st.Close(); cerr != nil {
			note += fmt.Sprintf("; store close fail (%s)", core.Redact(cerr.Error()))
		}
	}
	outcomes, perr := readPatternOutcomes143(runDir)
	if perr != nil {
		note += fmt.Sprintf("; patterns.jsonl read fail (%s) — pattern re-rank 0, fixed payoff order", core.Redact(perr.Error()))
		planner.SortHypotheses(hyps)
		return hyps, note + deferredNote143(hyps)
	}
	ordered, reasons := planner.ReorderByPatternMemory(hyps, outcomes, time.Now())
	for _, r := range reasons {
		fmt.Println("hunt:", r)
	}
	note += fmt.Sprintf("; pattern rows %d (30-din window), pattern-memory wajah %d named", len(outcomes), len(reasons))
	return ordered, note + deferredNote143(ordered)
}

func deferredNote143(hyps []planner.Hypothesis) string {
	return fmt.Sprintf("; deferred-by-memory gin-ti %d (budget kul %d hypothesis par, deferred samet; endpoint/pattern-star deferral named-baki)", planner.CountDeferred(hyps), len(hyps))
}

// readPatternOutcomes143 pichli hunt ki patterns.jsonl rows
// padhta hai. File absent = 0 row, error nahi (pehli hunt).
func readPatternOutcomes143(runDir string) ([]planner.PatternOutcome, error) {
	f, err := os.Open(filepath.Join(runDir, "patterns.jsonl"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []planner.PatternOutcome
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row patternAccountRow
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue // kharab row gin-ti se bahar, spray 0
		}
		ts, _ := time.Parse(time.RFC3339, row.TS)
		out = append(out, planner.PatternOutcome{PatternID: row.PatternID, Outcome: row.Outcome, TS: ts})
	}
	return out, sc.Err()
}
