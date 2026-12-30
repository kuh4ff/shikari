package main

// NEXT114 bridge proof: seeded parser record se signal mint.
// Pehle FAIL: Kind capitalized ("Endpoint"/"Candidate") bridge
// ke lowercase switch se kabhi match nahi hota tha, bucket/org
// class ka koi mint raasta nahi tha.

import (
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/tools"
)

func TestNext114BridgeMints(t *testing.T) {
	scope := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	cases := []struct {
		tool, flowID, consumer, raw, wantKind string
	}{
		{"getJS", "getJS.f1-js-extraction-from-page", "asset-store",
			"https://example.com/static/app.js\n", "js.bundle"},
		{"corsy", "corsy.f1-cors-audit", "candidate:cors",
			`{"https://example.com/api/me":{"class":"Origin reflected"}}`, "candidate:cors"},
		{"feroxbuster", "feroxbuster.f1-recursive-content-discovery", "candidate:exposed-path",
			"{\"type\":\"response\",\"url\":\"https://example.com/admin\",\"status\":200,\"content_length\":10}\n", "candidate:exposed-path"},
		{"cloudlist", "cloudlist.f1-own-account-asset-inventory", "asset-store",
			"{\"provider\":\"aws\",\"service\":\"s3\",\"dns_name\":\"lab-backup.s3.amazonaws.com\",\"public\":true}\n", "cloud.bucket-candidate"},
		{"s3enum", "s3enum.f1-bucket-name-enumeration-from", "asset-store",
			"lab-backup\n", "cloud.bucket-candidate"},
		{"whois", "whois.f1-org-registrar-lookup", "asset-store",
			"Registrant Organization: Lab Example Pvt Ltd\n", "org.terms-known"},
	}
	for _, tc := range cases {
		_, _, flow, ok := tools.LookupSeededFlow(tools.SeedFlowRegistry(), tc.flowID)
		if !ok {
			t.Fatalf("lookup %s", tc.flowID)
		}
		parsed := tools.ParseFlowOutput(tc.tool, flow, tc.raw)
		job := multiflow.Job{FlowID: tc.flowID, Tool: tc.tool, Target: "example.com"}
		sigs := multiflowBridgeRecordSignals(job, flow, parsed.Records, scope)
		found := false
		for _, s := range sigs {
			if s.Kind == tc.wantKind {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: signals=%+v records=%+v, want %s mint", tc.tool, sigs, parsed.Records, tc.wantKind)
		}
	}
}
