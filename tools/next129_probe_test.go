package tools

// NEXT129 probe: parser differentials for the GraphQL/DNS
// tools. graphw00f "could not detect" lines matched the
// keyword parser as tech records (negative counted as
// fingerprint), graphql-cop JSON verdicts parsed to zero
// records (degraded-empty on a real run), and a clean
// subjack verdict produced no negative record (ran proof
// impossible). Probe-first FAIL on pre-NEXT129 code.

import "testing"

func TestNext129ParserDifferentials(t *testing.T) {
	flow := ToolFlow{ID: "graphw00f.lanen4", Parser: "parseLaneN4", Gate: "auto"}
	recs := parseLaneN4("graphw00f", flow, "[*] Checking http://127.0.0.1:8080/graphql-strict\n[x] Could not find GraphQL anywhere.\n")
	for _, r := range recs {
		if r.Kind == "tech" {
			t.Fatalf("graphw00f negative line counted as tech: %+v", r)
		}
	}
	recs = parseLaneN4("graphw00f", flow, "[*] Checking http://127.0.0.1:8080/graphql\n[!] Found GraphQL at http://127.0.0.1:8080/graphql\n")
	found := false
	for _, r := range recs {
		if r.Kind == "tech" {
			found = true
		}
	}
	if !found {
		t.Fatalf("graphw00f positive engine line lost: %v", recs)
	}

	copFlow := ToolFlow{ID: "graphql-cop.lanen4", Parser: "parseLaneN4", Gate: "auto"}
	raw := `[{"title":"Introspection Query","description":"GraphQL introspection is enabled","impact":"Information Disclosure","severity":"LOW","curl_verify":"curl -X POST","result":true},{"title":"Field Suggestion","description":"Field suggestions are enabled","impact":"Information Disclosure","severity":"LOW","curl_verify":"curl -X POST","result":false}]`
	recs = parseLaneN4("graphql-cop", copFlow, raw)
	cands, negs := 0, 0
	for _, r := range recs {
		switch r.Kind {
		case "candidate:graphql-misconfig":
			cands++
		case "negative":
			negs++
		}
	}
	if cands != 1 || negs != 1 {
		t.Fatalf("graphql-cop records=%v want 1 candidate + 1 negative", recs)
	}

	subFlow := ToolFlow{ID: "subjack.f1-dangling-cname-check-on", Parser: "parseCandidateRows", Gate: "auto", Consumer: "candidate:takeover"}
	recs = ParseFlowOutput("subjack", subFlow, "old.twin.lab is not vulnerable\n").Records
	foundNeg := false
	for _, r := range recs {
		if r.Kind == "negative" {
			foundNeg = true
		}
		if r.Kind == KindCandidate {
			t.Fatalf("subjack clean line counted candidate: %+v", r)
		}
	}
	if !foundNeg {
		t.Fatalf("subjack clean verdict produced no negative record: %v", recs)
	}
}
