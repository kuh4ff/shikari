package tools

import (
	"strings"
	"testing"
)

type laneE2Fixture struct {
	Input   string
	Expect  string
	Control string // benign input: must yield zero candidates
}

func laneE2TestInput(flowID string) LaneE2Input {
	in := LaneE2Input{
		Target: "example.com", Port: 22,
		File: "staged/input.bin", Out: "quarantine/out", Extra: "staged/extra",
	}
	switch flowID {
	case "jq.f1-pipeline-glue-for-json", "jq.f2-hunter-query-over-session":
		in.Extra = "hosts"
	case "gpg.f2-encrypt-evidence-bundle-for":
		in.Extra = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
	case "linux-exploit-suggester.f1-staged-uname-package-list":
		in.Extra = "5.15.0"
	}
	return in
}

// Every converted flow: argv builds bounded, parser fixture parses
// with the expected record, benign control yields zero candidates.
func TestLaneE2ConvertedFixtures(t *testing.T) {
	if len(LaneE2ConvertedFlows) != 24 {
		t.Fatalf("converted = %d, want 24", len(LaneE2ConvertedFlows))
	}
	for _, f := range LaneE2ConvertedFlows {
		fx, ok := laneE2Fixtures[f.FlowID]
		if !ok {
			t.Errorf("%s: no fixture", f.FlowID)
			continue
		}
		argv, err := BuildLaneE2Argv(f.FlowID, laneE2TestInput(f.FlowID))
		if err != nil {
			t.Errorf("%s: argv: %v", f.FlowID, err)
			continue
		}
		for _, a := range argv {
			if strings.Contains(a, "{target}") || strings.Contains(a, "{file}") || strings.Contains(a, "{out}") || strings.Contains(a, "{extra}") || strings.Contains(a, "{port}") {
				t.Errorf("%s: unsubstituted placeholder in argv %q", f.FlowID, a)
			}
		}
		res := ParseLaneE2(f.FlowID, fx.Input)
		if res.Status != "parsed" {
			t.Errorf("%s: fixture status %q, want parsed", f.FlowID, res.Status)
			continue
		}
		found := false
		for _, r := range res.Records {
			if strings.Contains(r.Value, fx.Expect) {
				found = true
			}
			if strings.Contains(r.Value, "hunter2") {
				t.Errorf("%s: secret value recorded raw", f.FlowID)
			}
		}
		if !found {
			t.Errorf("%s: fixture expect %q not in records %+v", f.FlowID, fx.Expect, res.Records)
		}
		ctl := ParseLaneE2(f.FlowID, fx.Control)
		if n := LaneE2CandidateCount(ctl); n != 0 {
			t.Errorf("%s: benign control yielded %d candidates, want 0", f.FlowID, n)
		}
	}
}

// Accounting: 34 converted + 107 manual = 141, disjoint, distinct.
func TestLaneE2Accounting(t *testing.T) {
	seen := map[string]string{}
	for _, f := range LaneE2ConvertedFlows {
		if prev, dup := seen[f.FlowID]; dup {
			t.Errorf("duplicate %s in %s and converted", f.FlowID, prev)
		}
		seen[f.FlowID] = "converted"
	}
	for _, f := range LaneE2ManualFlows {
		if prev, dup := seen[f.FlowID]; dup {
			t.Errorf("duplicate %s in %s and manual", f.FlowID, prev)
		}
		seen[f.FlowID] = "manual"
		if _, err := BuildLaneE2Argv(f.FlowID, laneE2TestInput(f.FlowID)); err == nil {
			t.Errorf("%s: manual flow built argv, must refuse", f.FlowID)
		}
	}
	if len(seen) != 50 {
		t.Fatalf("distinct flows = %d, want 50 (delete-catalog)", len(seen))
	}
	if len(LaneE2ManualFlows) != 26 {
		t.Fatalf("manual = %d, want 26", len(LaneE2ManualFlows))
	}
}

// Builder refusals: flag-like target, jq free query, bad fingerprint,
// remote git clone, missing staged file.
func TestLaneE2BuilderRefusals(t *testing.T) {
	cases := []struct {
		flow string
		in   LaneE2Input
	}{
		{"curl.f1-single-request-replay-own", LaneE2Input{Target: "-oProxyCommand=x"}},
		{"jq.f1-pipeline-glue-for-json", LaneE2Input{File: "s.json", Extra: ".env"}},
		{"gpg.f2-encrypt-evidence-bundle-for", LaneE2Input{File: "e.tar", Out: "e.gpg", Extra: "short"}},
		{"git.f1-clone-staged-own-repo", LaneE2Input{File: "https://example.com/r.git", Out: "repo"}},
		{"tshark.f1-staged-pcap-protocol-stats", LaneE2Input{}},
		{"linux-exploit-suggester.f1-staged-uname-package-list", LaneE2Input{Extra: "5.15;id"}},
	}
	for _, c := range cases {
		if _, err := BuildLaneE2Argv(c.flow, c.in); err == nil {
			t.Errorf("%s: expected refusal, got argv", c.flow)
		}
	}
}

// Empty output is degraded-empty, never clean, for every converted flow.
func TestLaneE2EmptyIsDegraded(t *testing.T) {
	for _, f := range LaneE2ConvertedFlows {
		if res := ParseLaneE2(f.FlowID, "  \n"); res.Status != "degraded-empty" {
			t.Errorf("%s: empty status %q, want degraded-empty", f.FlowID, res.Status)
		}
	}
}
