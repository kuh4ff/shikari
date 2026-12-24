package main

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// Next-wave A wiring: discover tools split recon/crawl with
// missing tools in the denominator, validate modules degrade on
// needs-review, report formats record, and the shared report
// lines name every absent stage.
func TestCoverageStageWiring(t *testing.T) {
	tools := []discovery.ToolStatus{
		{Tool: "subfinder", Found: true, Ran: true, Funnel: discovery.Funnel{Parsed: 5, Routed: 5}},
		{Tool: "amass", Found: false, Ran: false, Note: "not installed"},
		{Tool: "katana", Found: true, Ran: true, Funnel: discovery.Funnel{Parsed: 9, Routed: 0, Orphaned: 9}},
		{Tool: "gau", Found: true, Ran: false, Note: "api key missing"},
	}
	recs := discoverCoverageRecords("example.com", tools, true, 12)
	byHunter := map[string]core.CoverageRecord{}
	for _, r := range recs {
		byHunter[r.Hunter] = r
		if ok, why := core.ValidCoverageRecord(r); !ok {
			t.Fatalf("invalid discover record %+v: %s", r, why)
		}
	}
	if r := byHunter["amass"]; r.Stage != "recon" || r.Outcome != "blocked" || r.Reason != "tool-missing" || r.HuntersTotal != 2 {
		t.Fatalf("missing recon tool must stay in denominator: %+v", r)
	}
	if r := byHunter["katana"]; r.Stage != "crawl" || r.Outcome != "degraded" || r.Reason != "dead-end-no-route" {
		t.Fatalf("dead-end crawl tool must degrade, never green: %+v", r)
	}
	if r := byHunter["gau"]; r.Reason != "key-missing" {
		t.Fatalf("key-gated crawl tool reason wrong: %+v", r)
	}
	if r := byHunter["asset-store"]; r.Outcome != "ran" {
		t.Fatalf("asset-store record wrong: %+v", r)
	}

	cands := []core.Candidate{
		{ID: "EV-1", Module: "h16_clientside"},
		{ID: "EV-2", Module: "a01_access"},
	}
	findings := []core.Candidate{{ID: "EV-2", Module: "a01_access"}}
	vrecs := validateCoverageRecords("example.com", cands, findings, map[string]bool{"EV-1": true}, false)
	vBy := map[string]core.CoverageRecord{}
	for _, r := range vrecs {
		vBy[r.Hunter] = r
	}
	if r := vBy["h16_clientside"]; r.Outcome != "degraded" || r.Reason != "needs-review" || r.HuntersTotal != 2 {
		t.Fatalf("needs-review module must degrade: %+v", r)
	}
	if r := vBy["a01_access"]; r.Outcome != "ran" || r.ConfirmedCount != 1 {
		t.Fatalf("confirmed module record wrong: %+v", r)
	}
	stopped := validateCoverageRecords("example.com", cands, nil, nil, true)
	foundBlocked := false
	for _, r := range stopped {
		if r.Hunter == "validate-loop" && r.Outcome == "blocked" && r.Reason == "approve-denied" {
			foundBlocked = true
		}
	}
	if !foundBlocked {
		t.Fatalf("gate-stopped validate must record blocked loop: %+v", stopped)
	}

	rrecs := reportCoverageRecords("example.com", []string{"md", "html", "sarif"}, 1)
	if len(rrecs) != 3 || rrecs[0].HuntersTotal != 3 || rrecs[0].Stage != "report" {
		t.Fatalf("report records wrong: %+v", rrecs)
	}

	// Shared lines on an empty run dir name every stage gap and
	// the missing asset store -- unknown, never zero/tested.
	lines := strings.Join(coverageReportLines(t.TempDir()), "\n")
	for _, want := range []string{
		"coverage[recon]: not-tested", "coverage[crawl]: not-tested",
		"coverage[hunt]: not-tested", "coverage[validate]: not-tested",
		"coverage[report]: not-tested", "asset store gap:",
	} {
		if !strings.Contains(lines, want) {
			t.Fatalf("missing honest gap %q:\n%s", want, lines)
		}
	}
}
