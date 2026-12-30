package main

// NEXT116 bridge proof: P2 parser record se signal mint.
// Pehle FAIL: class/source khaali, related-root chupke girta
// tha, wordlist/dangling/scrape-blocked mint raasta nahi tha,
// key:findomain-sources producer-missing tha.

import (
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/tools"
)

func TestNext116BridgeMints(t *testing.T) {
	scope := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	cases := []struct {
		tool, flowID, raw, wantKind string
	}{
		{"waybackurls", "waybackurls.f3-dated",
			"https://example.com/item?id=3\n", "endpoint.param:any"},
		{"massdns", "massdns.f1-bulk-dns-resolution-backend",
			"{\"name\":\"old.example.com\",\"status\":\"NXDOMAIN\",\"data\":{\"answers\":[{\"name\":\"old.example.com.\",\"type\":\"CNAME\",\"data\":\"gone.provider.test.\"}]}}\n",
			"dns.cname-dangling"},
		{"cewl", "cewl.f1-target-derived-wordlist-from",
			"portal\ninvoice\nadmin\n", "wordlist.target-derived"},
		{"assetfinder", "assetfinder.f2-related-roots-mode-only",
			"sibling.other.test\n", "scope.related-root-candidate"},
		{"subEX", "subEX.f2-engine-targeted-when-one",
			"captcha blocked by search engine\n", "scrape.blocked"},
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
	// Related-root kabhi host.candidate nahi banta (scope
	// decision queue hai, test target nahi).
	_, _, flow, _ := tools.LookupSeededFlow(tools.SeedFlowRegistry(),
		"assetfinder.f2-related-roots-mode-only")
	parsed := tools.ParseFlowOutput("assetfinder", flow, "sibling.other.test\n")
	job := multiflow.Job{FlowID: flow.ID, Tool: "assetfinder", Target: "example.com"}
	for _, s := range multiflowBridgeRecordSignals(job, flow, parsed.Records, scope) {
		if s.Kind == "host.candidate" {
			t.Errorf("related-root host.candidate ban gaya: %+v", s)
		}
	}
}

func TestNext116FindomainKeyProducer(t *testing.T) {
	// Presence sirf: env naam --list-keys capture se sabit
	// (42 source), value kabhi signal me nahi.
	none := multiflowSeedKeyPresentWithEnv(func(string) bool { return false },
		func(string) string { return "" })
	if none["findomain-sources"] {
		t.Fatalf("bina env key:findomain-sources mint ho gaya: %v", none)
	}
	present := multiflowSeedKeyPresentWithEnv(func(string) bool { return false },
		func(name string) string {
			if name == "FINDOMAIN_SHODAN_API_KEY" {
				return "dummy-test-value"
			}
			return ""
		})
	if !present["findomain-sources"] {
		t.Fatalf("env presence par key:findomain-sources nahi: %v", present)
	}
}
