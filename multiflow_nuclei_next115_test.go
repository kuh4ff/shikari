package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/multiflow"
	"shikari/discovery"
)

// NEXT115 wire helpers: partial -o merge (timeout findings
// survive, dedup exact), parsed count, commit outcome truth
// (clean only on exit 0 + readable -o; timeout never clean).
func TestNext115NucleiPartialMergeAndOutcome(t *testing.T) {
	dir := t.TempDir()
	outFile := filepath.Join(dir, "nuclei.jsonl")
	finding := `{"template-id":"exposure-a","host":"http://127.0.0.1:8080"}`
	partial := `{"template-id":"exposure-b","host":"http://127.0.0.1:8080"}`
	if err := os.WriteFile(outFile, []byte(finding+"\n"+partial+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	merged, parsed := multiflowNucleiMergePartial([]byte(finding+"\n"), outFile, false)
	if parsed != 2 {
		t.Errorf("parsed = %d, want 2 (stdout + partial, deduped)", parsed)
	}
	if strings.Count(string(merged), "exposure-a") != 1 {
		t.Errorf("duplicate finding survived merge: %s", merged)
	}
	// Clean exit + missing -o = unproven (-1), never clean.
	_, parsed = multiflowNucleiMergePartial(nil, filepath.Join(dir, "missing.jsonl"), true)
	if parsed != -1 {
		t.Errorf("clean+missing -o parsed = %d, want -1 unproven", parsed)
	}
	if got := multiflowNucleiCommitOutcome(discovery.ToolStatus{Status: "timeout", ExitCode: -1}, 2); got != "timeout" {
		t.Errorf("timeout outcome = %q", got)
	}
	if got := multiflowNucleiCommitOutcome(discovery.ToolStatus{Status: "ok", ExitCode: 0}, 0); got != "clean" {
		t.Errorf("proven-clean 0-finding outcome = %q, want clean", got)
	}
	if got := multiflowNucleiCommitOutcome(discovery.ToolStatus{Status: "ok", ExitCode: 0}, -1); got != "failed" {
		t.Errorf("unproven outcome = %q, want failed (no done mark)", got)
	}
	if got := multiflowNucleiCommitOutcome(discovery.ToolStatus{Status: "failed", ExitCode: 1}, 1); got != "failed" {
		t.Errorf("failed outcome = %q", got)
	}
}

// NEXT115 planner stamp: a shard job's template attr becomes
// a list file inside the run dir, never the template dir.
func TestNext115NucleiPlanStampsListFile(t *testing.T) {
	t.Setenv("SHIKARI_STATE_DIR", t.TempDir())
	tmplDir := t.TempDir()
	body := "id: a\ninfo:\n  name: a\n  severity: info\n  tags: exposure\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n"
	if err := os.WriteFile(filepath.Join(tmplDir, "a.yaml"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	runDir := t.TempDir()
	job := multiflow.Job{
		FlowID: "nuclei.exposure-shard", Tool: "nuclei", Target: "127.0.0.1", Cost: 5,
		Attrs: map[string]string{"url": "http://127.0.0.1:8080", "template": tmplDir},
	}
	shard, block := multiflowPlanNucleiShard(runDir, &job, 5)
	if block != "" || shard == nil {
		t.Fatalf("plan block=%q shard=%v", block, shard)
	}
	if job.Attrs["template"] == tmplDir || !strings.HasSuffix(job.Attrs["template"], ".txt") {
		t.Errorf("template attr = %q, want shard list file", job.Attrs["template"])
	}
	if !strings.HasSuffix(job.Attrs["output_file"], ".jsonl") {
		t.Errorf("output_file = %q, want .jsonl", job.Attrs["output_file"])
	}
	if shard.plan.Dispatched != 1 || shard.plan.Runnable != 1 {
		t.Errorf("dispatched %d runnable %d, want 1/1", shard.plan.Dispatched, shard.plan.Runnable)
	}
	// f6 single-template flow is not ledger-sharded.
	job6 := multiflow.Job{FlowID: "nuclei.f6-reconfirm-single-template", Tool: "nuclei",
		Attrs: map[string]string{"template": filepath.Join(tmplDir, "a.yaml")}}
	if s, b := multiflowPlanNucleiShard(runDir, &job6, 5); s != nil || b != "" {
		t.Errorf("f6 shard=%v block=%q, want nil/empty", s, b)
	}
}
