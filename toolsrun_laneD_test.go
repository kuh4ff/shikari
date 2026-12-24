package main

import (
	"strings"
	"testing"

	"shikari/tools"
)

// Tools-run lane D: approve-gated registry rows name the exact
// next action; the gate itself stays.
func TestApproveGateNextActionLaneD(t *testing.T) {
	if got := approveGateNextAction("payload"); !strings.Contains(got, "--payloads --approve payloads") {
		t.Fatalf("payload next action = %q", got)
	}
	if got := approveGateNextAction("exploit"); !strings.Contains(got, "--approve") || !strings.Contains(got, "exploit") {
		t.Fatalf("exploit next action = %q", got)
	}
	tool := tools.Tool{Name: "ffuf", Binary: "ffuf", Platforms: []string{"linux/amd64", "windows/amd64"}}
	contract := tools.ToolContract{Name: "ffuf", FeedsHunt: true, ApproveGate: "payload"}
	status, reason := classifyToolNoEvidence(tool, contract, true, runApprovals{})
	// ffuf may or may not resolve on the test machine; when it
	// does, the approve branch must name the flag.
	if status == "blocked" && strings.Contains(reason, "approve-gated") &&
		!strings.Contains(reason, "--payloads --approve payloads") {
		t.Fatalf("approve reason lacks next action: %q", reason)
	}
}
