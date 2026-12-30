package main

// NEXT119 bridge proof: uncover host+a+port se
// host.resolved + port.open mint, ncat banner product+
// version se tech.version-known mint, harvester host+a se
// host.resolved mint. Pehle FAIL: parser field kho deta
// tha, banner record hi nahi banta tha, mint 0.

import (
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/tools"
)

func TestNext119BridgeMints(t *testing.T) {
	scope := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	cases := []struct {
		tool, flowID, raw string
		wantKinds         []string
	}{
		{"uncover", "uncover.f1-multi-engine-host-discovery",
			"{\"host\":\"api.example.com\",\"ip\":\"192.0.2.7\",\"port\":8443,\"source\":\"shodan\"}\n",
			[]string{"host.resolved", "port.open"}},
		{"ncat", "ncat.f1-banner-grab-single-in",
			"SSH-2.0-OpenSSH_9.6\n",
			[]string{"tech.version-known"}},
		{"theharvester", "theharvester.f1-passive-sources-emails-hosts",
			"{\"hosts\":[\"api.example.com:192.0.2.9\"],\"emails\":[\"a@example.com\"]}",
			[]string{"host.resolved"}},
	}
	for _, tc := range cases {
		_, _, flow, ok := tools.LookupSeededFlow(tools.SeedFlowRegistry(), tc.flowID)
		if !ok {
			t.Fatalf("lookup %s", tc.flowID)
		}
		parsed := tools.ParseFlowOutput(tc.tool, flow, tc.raw)
		job := multiflow.Job{FlowID: tc.flowID, Tool: tc.tool, Target: "example.com"}
		sigs := multiflowBridgeRecordSignals(job, flow, parsed.Records, scope)
		for _, want := range tc.wantKinds {
			found := false
			for _, s := range sigs {
				if s.Kind == want {
					found = true
				}
			}
			if !found {
				t.Errorf("%s: signals=%+v records=%+v, want %s mint", tc.tool, sigs, parsed.Records, want)
			}
		}
	}
	// Bina version banner tech.version-known mint nahi karega.
	_, _, flow, _ := tools.LookupSeededFlow(tools.SeedFlowRegistry(),
		"ncat.f1-banner-grab-single-in")
	parsed := tools.ParseFlowOutput("ncat", flow, "220 mail ESMTP ready\n")
	job := multiflow.Job{FlowID: flow.ID, Tool: "ncat", Target: "example.com"}
	for _, s := range multiflowBridgeRecordSignals(job, flow, parsed.Records, scope) {
		if s.Kind == "tech.version-known" {
			t.Errorf("bina version banner se tech.version-known mint: %+v", s)
		}
	}
}
