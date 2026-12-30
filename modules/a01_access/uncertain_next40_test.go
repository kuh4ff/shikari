package a01_access

// NEXT40 uncertain counting honesty (unit, seeded records
// only): same pair+control+object+reason uncertain via two
// extraction kinds, or with different baseline/cross
// statuses, = alag named rows (first-wins merge band);
// exact duplicate dedups; method case ("post" vs "POST")
// ek hi distinct endpoint ginta hai. Distinct =
// method+URL+object (1), named rows = 3. Uncertain
// candidate nahi, leak pair row me nahi.

import "testing"

func TestNext40UncertainKindAndStatusRowsDistinctOne(t *testing.T) {
	mk := func(aBase, bCross int) PairResult {
		return PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
			Control: controlUncertainEmptyBody, ObjectID: "101",
			ABase: aBase, BCross: bCross,
			Note: "signal-2 repeat did not reproduce - named uncertain"}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		{
			URL: "http://127.0.0.1/api/deal", Method: "post", Kind: "body-id",
			Pairs: []PairResult{
				mk(204, 204),
				mk(204, 204), // exact duplicate: dedup
				mk(204, 200), // alag cross status: alag row
				{A: "test-a", B: "test-b", Verdict: "leak", Leak: true,
					Control: "passed", ObjectID: "102", Note: "seeded leak"},
			},
		},
		{
			// Same endpoint-object, method case alag, kind
			// alag: distinct wahi 1, named row dusri kind ki.
			URL: "http://127.0.0.1/api/deal", Method: "POST", Kind: "path-numeric",
			Pairs: []PairResult{mk(204, 204)},
		},
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 1 || len(rep.UncertainRows) != 3 {
		t.Fatalf("uncertain distinct=%d rows=%d want 1/3 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	kinds := map[string]bool{}
	statuses := map[int]bool{}
	for _, row := range rep.UncertainRows {
		if row.Method != "POST" || row.ObjectID != "101" ||
			row.Control != controlUncertainEmptyBody {
			t.Errorf("uncertain row wrong method/object/control: %+v", row)
		}
		kinds[row.Kind] = true
		statuses[row.BCross] = true
	}
	if !kinds["body-id"] || !kinds["path-numeric"] {
		t.Errorf("kind evidence lost (first-wins merge): %+v", rep.UncertainRows)
	}
	if !statuses[204] || !statuses[200] {
		t.Errorf("status evidence lost (first-wins merge): %+v", rep.UncertainRows)
	}
}
