package a01_access

// NEXT39 uncertain counting honesty (unit, seeded records
// only): same pair+control+object uncertain for two
// different wajah = 2 named rows, 1 distinct; exact
// duplicate dedups; uncertain row on an endpoint that also
// leaked via another pair still counts in distinct (kabhi
// "0 distinct, N named" nahi). Uncertain candidate nahi.

import "testing"

func TestNext39UncertainDistinctReasonsAndLeakedEndpoint(t *testing.T) {
	mk := func(note string) PairResult {
		return PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
			Control: controlUncertainEmptyBody, ObjectID: "101", Note: note}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{{
		URL: "http://127.0.0.1/api/deal", Method: "POST", Kind: "body-id",
		Leaked: true, // another pair/object on this endpoint leaked
		Pairs: []PairResult{
			mk("guest denied - named uncertain-empty-body"),
			mk("guest also empty-success - named uncertain-empty-body"),
			mk("guest denied - named uncertain-empty-body"), // exact dup
			{A: "test-a", B: "test-b", Verdict: "leak", Leak: true,
				Control: "passed", ObjectID: "102", Note: "seeded leak"},
		},
	}}}
	summarizeUncertain(rep)
	if rep.Uncertain != 1 || len(rep.UncertainRows) != 2 {
		t.Fatalf("uncertain distinct=%d rows=%d want 1/2 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	// Both wajah named, deterministic order, leak pair absent.
	if rep.UncertainRows[0].Reason == rep.UncertainRows[1].Reason {
		t.Errorf("two wajah merged into one reason: %+v", rep.UncertainRows)
	}
	for _, row := range rep.UncertainRows {
		if row.ObjectID != "101" || row.Control != controlUncertainEmptyBody {
			t.Errorf("uncertain row wrong object/control: %+v", row)
		}
	}
}
