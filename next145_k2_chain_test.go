package main

import (
	"strings"
	"testing"

	"shikari/core"
)

// NEXT145 K2 band production-shape: runChainLoop validate
// verdicts ApplyValidateVerdicts se fold karta hai, lines
// chains report me named hain.
func TestNext145K2ChainLoopValidateVerdictLines(t *testing.T) {
	dir := t.TempDir()
	writeChainLabAssets(t, dir, "a.example.com")
	cands := []core.Candidate{
		{ID: "EV-1", Module: "h07_ssrf", Title: "SSRF", URL: "https://a.example.com/fetch?url=x"},
		{ID: "EV-2", Module: "h07_ssrf", Title: "SSRF refuted", URL: "https://a.example.com/fetch?url=y"},
	}
	rep, err := runChainLoop(chainLoopInput{
		RunDir: dir, Target: "a.example.com", Phase: "validate",
		Candidates: cands, Findings: []core.Candidate{cands[0]},
		RefutedIDs: []string{"EV-2"},
		Inventory:  chainLabInventory("a.example.com"),
	})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(rep.ValidateVerdictLines, "\n")
	if !strings.Contains(joined, "CONFIRMED by validate") {
		t.Fatalf("validate verdict lines nahi: %v", rep.ValidateVerdictLines)
	}
	if got := hopState(rep, "a.example.com", "chain.ssrf-cloud", "confirm-ssrf"); got != "confirmed" {
		t.Fatalf("confirm-ssrf state %q want confirmed (precedence confirmed > refuted)", got)
	}
	t.Logf("verdict lines: %s", joined)
}
