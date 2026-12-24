package ai

import (
	"encoding/json"
	"os"
	"strconv"
	"testing"
)

// Golden-set retrieval eval (RAG expansion): ai/golden/cases.json
// holds one query per knowledge entry (G01..G18 -> K01..K18).
// Precision@1 is the fraction whose correct entry ranks first.
// The corpus here is the signed KB only — past hunt evidence is
// excluded, so the number measures the KB itself, not the evidence.
//
// The test FAILS below 100% precision on purpose: a miss means
// either the KB text or the case query is ambiguous, and the fix
// belongs in the KB text (distinctive terms per family), not in a
// lowered threshold. Misses are logged with the top-3 ranking so
// the failure says exactly which case missed and why.
type goldenCase struct {
	ID     string `json:"id"`
	Query  string `json:"query"`
	Expect string `json:"expect"`
}

type goldenSet struct {
	Cases []goldenCase `json:"cases"`
}

func loadGoldenSet(t *testing.T) goldenSet {
	t.Helper()
	data, err := os.ReadFile("../../ai/golden/cases.json")
	if err != nil {
		t.Fatalf("read golden set: %v", err)
	}
	var gs goldenSet
	if err := json.Unmarshal(data, &gs); err != nil {
		t.Fatalf("parse golden set: %v", err)
	}
	if len(gs.Cases) < 10 {
		t.Fatalf("want >=10 golden cases, got %d", len(gs.Cases))
	}
	return gs
}

// EvalGoldenPrecision runs the golden set against the real KB and
// returns (correct, total, misses). Shared by the test and by any
// caller that wants the number without failing.
func EvalGoldenPrecision(kb []Entry, gs goldenSet) (correct int, total int, misses []string) {
	ix := BuildIndex(KnowledgeDocs(kb))
	total = len(gs.Cases)
	for _, c := range gs.Cases {
		got := ix.Retrieve(c.Query, 3)
		if len(got) > 0 && got[0].Doc.ID == c.Expect {
			correct++
			continue
		}
		rank := "no hits"
		if len(got) > 0 {
			rank = got[0].Doc.ID + " (" + formatScore(got[0].Score) + ")"
			if len(got) > 1 {
				rank += ", 2nd " + got[1].Doc.ID + " (" + formatScore(got[1].Score) + ")"
			}
			if len(got) > 2 {
				rank += ", 3rd " + got[2].Doc.ID + " (" + formatScore(got[2].Score) + ")"
			}
		}
		misses = append(misses, c.ID+" want "+c.Expect+" got "+rank+" for query "+quote(c.Query))
	}
	return correct, total, misses
}

func formatScore(s float64) string {
	return strconv.FormatFloat(s, 'f', 3, 64)
}

func quote(s string) string { return strconv.Quote(s) }

func TestGoldenRetrievalPrecision(t *testing.T) {
	kb := loadRealKB(t)
	gs := loadGoldenSet(t)
	correct, total, misses := EvalGoldenPrecision(kb, gs)
	t.Logf("golden retrieval precision@1: %d/%d", correct, total)
	for _, m := range misses {
		t.Logf("MISS: %s", m)
	}
	if correct != total {
		t.Fatalf("want precision@1 %d/%d, got %d/%d; misses:\n%v",
			total, total, correct, total, misses)
	}
}
