package main

import (
	"strings"
	"testing"

	"shikari/tools"
)

// Integration regression (Lane A --auto-approve x Lane B catalog
// class stamp, 22 Dec 2026): classifyToolNoEvidence sahi kehta
// tha "skipped: signal-gated -- auto-approve was ON ...", lekin
// stampRegistryRowClass ke baad NamedState
// cannot-run:catalog-only / "No runner is wired" ban jata tha
// (class prefix + approval note ke catalog/approve/gate shabd
// CannotRunState ke keyword scan ko fasate the). Feeds-hunt tool
// ka runner hai; asal wajah signal nahi aaya. Web-pipeline
// auto-approved row par wahi scan approve-gated bolta tha.
// Reason strings classifyToolNoEvidence ke exact format me hain
// taaki test machine par binary installed hai ya nahi, ispar
// nirbhar na kare.
func TestAutoApproveCatalogIntegrationRowState(t *testing.T) {
	autoNote := "auto-approve was ON this run (run-manifest.json auto_approve=true; gate brute auto-approved, source=auto-approve); "
	cases := []struct {
		name       string
		class      string
		status     string
		reason     string
		wantState  string
		bannedText string
	}{
		{
			name:  "feeds non-web signal skip auto",
			class: tools.FlowCatalogOnly, status: "skipped",
			reason: "skipped: signal-gated -- " + autoNote +
				"contract trigger=signal (flow catalog-only) and its signal did not fire or was not scheduled in this command; not covered",
			wantState: "cannot-run:signal",
		},
		{
			name:  "web pipeline not-scheduled auto",
			class: tools.FlowWebPipeline, status: "skipped",
			reason: "skipped: not-scheduled-this-command -- " +
				strings.Replace(autoNote, "gate brute", "gate payload", 1) +
				"installed, but scheduled by the hunt phase, flow web-pipeline; this run journal has no record for it (not scheduled / no surface / budget in this run), treat as not covered",
			wantState: "cannot-run:not-scheduled",
		},
		{
			name:  "feeds non-web missing binary",
			class: tools.FlowCatalogOnly, status: "blocked",
			reason:    "blocked: missing -- binary hydra not installed/resolved on this machine (install: shikari tools install hydra); not covered by this run",
			wantState: "cannot-run:tool-missing",
		},
		{
			name:  "feeds non-web approve-gated bina auto",
			class: tools.FlowCatalogOnly, status: "blocked",
			reason:    "blocked: approve-gated -- contract approve_gate=brute and no approval was recorded in this run; not covered; next action: re-run with the explicit --approve flag for the brute class if program scope allows it",
			wantState: "cannot-run:approve-gated",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			row := registryRow{ID: "hydra", Kind: "tool", Name: "hydra",
				Status: tc.status, Reason: tc.reason}
			stampRegistryRowClass(&row, tc.class)
			if row.Class != tc.class {
				t.Errorf("class = %q, want %q", row.Class, tc.class)
			}
			if row.NamedState != tc.wantState {
				t.Errorf("named_state = %q, want %q (action %q, reason %q)",
					row.NamedState, tc.wantState, row.NextAction, row.Reason)
			}
			if strings.Contains(row.NextAction, "No runner is wired") {
				t.Errorf("feeds-hunt row ko no-runner action mila: %q", row.NextAction)
			}
			if strings.Contains(tc.reason, "auto-approve was ON") &&
				strings.Contains(row.NextAction, "--approve") {
				t.Errorf("auto-approved row approval mangti hai: %q", row.NextAction)
			}
		})
	}
}
