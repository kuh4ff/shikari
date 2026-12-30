package a01_access

// NEXT44 uncertain identity honesty (unit, seeded
// records only): NEXT43 named baki — query-credential
// wala URL row me verbatim chhapta tha. Credential-naam
// param ka value redact, naam verbatim; wahi evidence
// dusre token value / pct-encoded naam roop ke saath ek
// hi row/distinct. Canonical-exact match hi: token_type
// / monkey / bare key redact nahi (resource data ho
// sakta hai), unka value alag to alag row waisa hi.
// Uncertain candidate nahi, leak pair row me nahi.

import (
	"strings"
	"testing"
)

func TestNext44UncertainQueryCredentialRedaction(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	rep := &DeepReport{Endpoints: []EndpointResult{
		{
			URL: "https://example.test/api/items?api_key=labsecretone&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// Same evidence, dusra credential value +
			// pct-encoded param naam (api%5Fkey):
			// credential identity nahi — merge.
			URL: "https://example.test/api/items?api%5Fkey=labsecrettwo&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// Access-token + password dono redact, baaki
			// param verbatim.
			URL: "https://example.test/api/items?access_token=labsecretthree&password=labpassfour&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// token_type / monkey / bare key canonical
			// credential naam nahi — redact nahi, alag
			// row/distinct waisa hi.
			URL: "https://example.test/api/items?token_type=bearer&monkey=banana&key=resourcekey&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{
				base,
				{A: "test-a", B: "test-b", Verdict: "leak", Leak: true,
					Control: "passed", ObjectID: "44", Note: "seeded leak"},
			},
		},
	}}
	summarizeUncertain(rep)
	// Distinct: api_key redacted (2 record merge),
	// access_token+password redacted, non-credential
	// params verbatim = 3 distinct, 3 rows.
	if rep.Uncertain != 3 || len(rep.UncertainRows) != 3 {
		t.Fatalf("uncertain distinct=%d rows=%d want 3/3 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?api_key=REDACTED&page=2":                                true,
		"https://example.test/api/items?access_token=REDACTED&password=REDACTED&page=2":         true,
		"https://example.test/api/items?token_type=bearer&monkey=banana&key=resourcekey&page=2": true,
	}
	for _, row := range rep.UncertainRows {
		for _, leak := range []string{"labsecretone", "labsecrettwo", "labsecretthree", "labpassfour"} {
			if strings.Contains(row.URL, leak) {
				t.Errorf("uncertain row leaks query credential %q: %+v", leak, row)
			}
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
