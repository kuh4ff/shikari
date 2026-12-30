package a01_access

// NEXT41 uncertain identity-normalisation honesty (unit,
// seeded records only): same uncertain evidence re-recorded
// with case/padding variants of kind/roles/control, padded
// object id, extra reason whitespace, or a URL differing
// only in scheme/host case + fragment = ek hi named row,
// ek hi distinct (headline inflation band). Alag object
// ya alag wajah ab bhi alag row (NEXT39/40 waisa hi).
// Uncertain candidate nahi, leak pair row me nahi.

import "testing"

func TestNext41UncertainIdentityNormalisation(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	variant := PairResult{A: " Test-A ", B: "TEST-B", Verdict: "uncertain",
		Control: " Uncertain-Empty-Body ", ObjectID: " 42 ",
		ABase: 204, BCross: 204,
		Note: "owner  and   cross empty success - named uncertain"}
	otherObject := base
	otherObject.ObjectID = "43"
	otherReason := base
	otherReason.Note = "guest also empty success - named uncertain"
	rep := &DeepReport{Endpoints: []EndpointResult{
		{
			URL: "http://example.test/api/deal", Method: "post", Kind: "body-id",
			Pairs: []PairResult{
				base,
				otherObject,
				otherReason,
				{A: "test-a", B: "test-b", Verdict: "leak", Leak: true,
					Control: "passed", ObjectID: "44", Note: "seeded leak"},
			},
		},
		{
			// Same evidence, identity roop alag: scheme/host
			// case + fragment, kind case/padding, method case.
			URL: "HTTP://EXAMPLE.test/api/deal#section", Method: "POST", Kind: " Body-ID ",
			Pairs: []PairResult{variant},
		},
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 2 || len(rep.UncertainRows) != 3 {
		t.Fatalf("uncertain distinct=%d rows=%d want 2/3 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	for _, row := range rep.UncertainRows {
		if row.Method != "POST" || row.URL != "http://example.test/api/deal" ||
			row.Kind != "body-id" || row.A != "test-a" || row.B != "test-b" ||
			row.Control != controlUncertainEmptyBody {
			t.Errorf("uncertain row not normalised: %+v", row)
		}
		if row.ObjectID != "42" && row.ObjectID != "43" {
			t.Errorf("uncertain row object id not trimmed: %+v", row)
		}
	}
}
