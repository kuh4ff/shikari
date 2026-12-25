package main

import (
	"strings"
	"testing"

	"shikari/core/multiflow"
)

// Hunt-next5: wafme0w --output must end .json (".out" exit 1
// every lab flow); sourcemapper -output is a directory.
func TestHuntNext5OutputFileShapes(t *testing.T) {
	runDir, scope := laneMFixture(t)
	for flow, suffix := range map[string]string{
		"wafme0w.f1-baseline-flow":                     ".json",
		"sourcemapper.f1-jsurl-discover-unpack-source": "-maps",
		"afrog.f1-fingerprint-first":                   ".out",
	} {
		job := multiflow.Job{FlowID: flow, Target: "http://127.0.0.1:12791", Attrs: map[string]string{}}
		got := multiflowBridgeSupplyInputs(runDir, scope, job, false)
		if !strings.HasSuffix(got.Attrs["output_file"], suffix) {
			t.Errorf("%s output_file=%q want suffix %s", flow, got.Attrs["output_file"], suffix)
		}
	}
}

// Hunt-next5: a done tool record with real stdout bytes is
// answered evidence; a degraded-empty outcome must not
// override ran (bxss/x8/gitleaks lab class).
func TestHuntNext5RegistryStdoutEvidence(t *testing.T) {
	j := &journalData{Records: []journalRecord{
		{Kind: "tool", Name: "bxss", Module: "tools_bxss", Status: "done", StdoutBytes: 921, TS: "2026-12-25T18:25:12Z"},
		{Kind: "tool", Name: "bxss", Module: "tools_bxss", Status: "degraded-empty", Reason: "empty-unproven", Outcome: true, TS: "2026-12-25T18:27:16Z"},
	}}
	for _, r := range buildRegistryAccounting(&bundleModel{}, j) {
		if r.ID == "bxss" && r.Status != "ran" {
			t.Fatalf("bxss registry status=%q reason=%q, want ran", r.Status, r.Reason)
		}
	}
}
