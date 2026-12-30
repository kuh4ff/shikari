package a01_access

// NEXT42 uncertain default-port identity honesty (unit,
// seeded records only): https://host:443/x aur
// https://host/x ek hi origin hai (http:80 waisa hi) —
// same uncertain evidence default-port roop me dobara
// record ho to ek hi named row, ek hi distinct.
// Non-default port (https:8443, http:443) alag origin —
// alag row/distinct waisa hi. Query-order/trailing-slash
// merge nahi (server-semantics guess, named baki).
// Uncertain candidate nahi, leak pair row me nahi.

import "testing"

func TestNext42UncertainDefaultPortNormalisation(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	rep := &DeepReport{Endpoints: []EndpointResult{
		{
			URL: "https://example.test/api/deal", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// Same evidence, default port likha hua.
			URL: "https://example.test:443/api/deal", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// Non-default port: alag origin, alag row.
			URL: "https://example.test:8443/api/deal", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// http par 443 default nahi: alag origin.
			URL: "http://example.test:443/api/deal", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// http default port: pehle wale http se ek.
			URL: "http://example.test/api/deal", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL: "http://example.test:80/api/deal", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{
				base,
				{A: "test-a", B: "test-b", Verdict: "leak", Leak: true,
					Control: "passed", ObjectID: "44", Note: "seeded leak"},
			},
		},
	}}
	summarizeUncertain(rep)
	// Distinct origins: https, https:8443, http:443, http
	// = 4 distinct, 4 named rows (default-port variants
	// merge, non-default alag).
	if rep.Uncertain != 4 || len(rep.UncertainRows) != 4 {
		t.Fatalf("uncertain distinct=%d rows=%d want 4/4 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/deal":      true,
		"https://example.test:8443/api/deal": true,
		"http://example.test:443/api/deal":   true,
		"http://example.test/api/deal":       true,
	}
	for _, row := range rep.UncertainRows {
		if !wantURLs[row.URL] {
			t.Errorf("uncertain row URL not default-port normalised: %+v", row)
		}
		delete(wantURLs, row.URL)
	}
	if len(wantURLs) != 0 {
		t.Errorf("missing uncertain origins: %v", wantURLs)
	}
}
