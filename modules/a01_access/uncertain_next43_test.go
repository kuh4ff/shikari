package a01_access

// NEXT43 uncertain identity honesty (unit, seeded
// records only): (a) userinfo credential hai — row URL
// me verbatim nahi chhapna chahiye aur wahi evidence
// userinfo ke saath/bina ek hi row/distinct hai;
// (b) unreserved percent-encoding (RFC 3986 6.2.2.2)
// path+query me usi character ke barabar hai — merge.
// Reserved encoding (%2F) decode nahi: alag row waisa
// hi. Query-order/trailing-slash merge nahi (named
// baki). Uncertain candidate nahi, leak pair row me
// nahi.

import (
	"strings"
	"testing"
)

func TestNext43UncertainUserinfoAndUnreservedPct(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	rep := &DeepReport{Endpoints: []EndpointResult{
		{
			URL: "https://example.test/api/~user?x=~y", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// Same evidence, userinfo + unreserved pct roop.
			URL: "https://labuser:labpass@example.test/api/%7Euser?x=%7ey", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// Reserved encoding: alag resource ho sakta
			// hai, decode nahi — alag row/distinct.
			URL: "https://example.test/api/a%2Fb?x=~y", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{
				base,
				{A: "test-a", B: "test-b", Verdict: "leak", Leak: true,
					Control: "passed", ObjectID: "44", Note: "seeded leak"},
			},
		},
		{
			// Unreserved letter pct bhi wahi resource.
			URL: "https://example.test/%61pi/~user?x=~y", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
	}}
	summarizeUncertain(rep)
	// Distinct: /api/~user?x=~y (userinfo+pct variants
	// merge) aur /api/a%2Fb?x=~y = 2 distinct, 2 rows.
	if rep.Uncertain != 2 || len(rep.UncertainRows) != 2 {
		t.Fatalf("uncertain distinct=%d rows=%d want 2/2 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/~user?x=~y": true,
		"https://example.test/api/a%2Fb?x=~y": true,
	}
	for _, row := range rep.UncertainRows {
		if strings.Contains(row.URL, "labuser") || strings.Contains(row.URL, "labpass") {
			t.Errorf("uncertain row leaks userinfo credential: %+v", row)
		}
		if !wantURLs[row.URL] {
			t.Errorf("uncertain row URL not normalised: %+v", row)
		}
		delete(wantURLs, row.URL)
	}
	if len(wantURLs) != 0 {
		t.Errorf("missing uncertain origins: %v", wantURLs)
	}
}
