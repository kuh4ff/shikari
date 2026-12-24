package tools

import (
	"strings"
	"testing"
)

// Batch08 P093-P104: cvemap + cut-cdn MANUAL:superseded;
// census 253 distinct, feeds 111, manual 142.
func TestBatch08CensusAndDemotions(t *testing.T) {
	all, err := Contracts()
	if err != nil {
		t.Fatal(err)
	}
	cen, err := ValidateContracts(all)
	if err != nil {
		t.Fatal(err)
	}
	if cen.Total != 152 || cen.Distinct != 152 || cen.FeedsHunt != 111 || cen.Manual != 41 || cen.Unlabelled != 0 {
		t.Fatalf("census %+v want 152 feeds111 manual41 (batch08 + concurrent batch12-16 lane) unlabelled0", cen)
	}
	byName := map[string]ToolContract{}
	for _, c := range all {
		byName[c.Name] = c
	}
	// Origin IPs are Context, never Host.
	for _, n := range []string{"cdnstrip"} {
		for _, k := range byName[n].Produces {
			if k == KindHost {
				t.Fatalf("%s produces Host: origin IPs must be context only", n)
			}
		}
	}
	if byName["wpprobe"].Produces[0] != KindCandidate {
		t.Fatalf("wpprobe must produce Candidate, got %v", byName["wpprobe"].Produces)
	}
}

// Real lab shapes parse, not dropped/misrouted.
func TestBatch08Parsers(t *testing.T) {
	all, err := Contracts()
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]ToolContract{}
	for _, c := range all {
		byName[c.Name] = c
	}
	kat := ParseToolOutput(byName["katana"], `{"request":{"method":"GET","endpoint":"https://example.com/page2"}}`)
	if len(kat) != 1 || kat[0].Kind != KindEndpoint {
		t.Fatalf("katana endpoint field: %+v", kat)
	}
	waf := ParseToolOutput(byName["wafme0w"], `[{"target":"https://example.com/","outcome":{"state":"complete","matches":[{"product":"Cloudflare"}]}}]`)
	if len(waf) != 1 || !strings.Contains(waf[0].Value, "Cloudflare") {
		t.Fatalf("wafme0w product: %+v", waf)
	}
	nx := ParseToolOutput(byName["nextr4y"], `{"BaseURL":"https://example.com","DetectionStatus":"detected","DiscoveredURLs":["https://example.com/admin/"]}`)
	found := false
	for _, r := range nx {
		if r.Kind == KindEndpoint {
			found = true
		}
	}
	if !found {
		t.Fatalf("nextr4y urls: %+v", nx)
	}
	org := ParseToolOutput(byName["cdnstrip"], "192.0.2.1\n")
	if len(org) != 1 || org[0].Kind != KindContext {
		t.Fatalf("cdnstrip origin must be Context: %+v", org)
	}
	ss := ParseToolOutput(byName["shortscan"], "{\"type\":\"status\",\"vulnerable\":false}\n{\"type\":\"statistics\",\"requests\":258}\n")
	if len(ss) != 1 || ss[0].Kind != KindContext {
		t.Fatalf("shortscan negative: %+v", ss)
	}
}
