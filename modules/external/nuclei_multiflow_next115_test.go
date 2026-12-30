package external

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// NEXT115 fixture: 40 http templates, severities spread,
// max-request 10 each. Whole-dir cost = 400/target; at
// rate 5 x timeout 60s x safety 0.5 budget = 150, so a
// ledger shard must dispatch a strict subset whose summed
// cost fits the budget, critical first.
func next115TemplateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	sevs := []string{"info", "low", "medium", "high", "critical"}
	for i := 0; i < 40; i++ {
		sev := sevs[i%len(sevs)]
		body := fmt.Sprintf("id: tmpl-%02d\ninfo:\n  name: t%d\n  severity: %s\n  tags: exposure,misconfig\n  metadata:\n    max-request: 10\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/x%d\"\n", i, i, sev, i)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("tmpl-%02d.yaml", i)), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestNext115MultiflowShardBudgetAndPriority(t *testing.T) {
	t.Setenv(NucleiStateDirEnv, t.TempDir())
	dir := next115TemplateDir(t)
	plan, err := PlanNucleiMultiflowShard(NucleiShardRequest{
		FlowID: "nuclei.f5-authenticated-shard", TemplateDir: dir,
		TargetURL: "http://127.0.0.1:8080", Rate: 5,
		Timeout: 60 * time.Second, Auth: true, ListDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Budget != 150 {
		t.Errorf("budget = %d, want 150 (5*60*0.5)", plan.Budget)
	}
	if plan.Cost > plan.Budget {
		t.Errorf("shard cost %d exceeds budget %d (whole-dir bug)", plan.Cost, plan.Budget)
	}
	if plan.Runnable != 40 || plan.Dispatched >= plan.Runnable || plan.Dispatched == 0 {
		t.Errorf("dispatched %d of runnable %d, want strict non-empty subset", plan.Dispatched, plan.Runnable)
	}
	data, err := os.ReadFile(plan.ListFile)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Fields(string(data))
	if len(lines) != plan.Dispatched {
		t.Errorf("list file lines %d != dispatched %d", len(lines), plan.Dispatched)
	}
	// Severity priority: critical templates are i%5==4
	// (04,09,...,39); first shard lines must be criticals.
	for _, l := range lines[:3] {
		base := filepath.Base(l)
		var n int
		fmt.Sscanf(base, "tmpl-%02d.yaml", &n)
		if n%5 != 4 {
			t.Errorf("shard not severity-priority packed, early line %s", base)
		}
	}
	if !strings.Contains(plan.Summary, "of 40 runnable") {
		t.Errorf("summary lacks dispatched/runnable honesty: %s", plan.Summary)
	}
}

func TestNext115MultiflowShardFilterAndCommit(t *testing.T) {
	t.Setenv(NucleiStateDirEnv, t.TempDir())
	dir := next115TemplateDir(t)
	listDir := t.TempDir()
	// Exposure filter info,low,medium: 24 of 40 runnable.
	plan, err := PlanNucleiMultiflowShard(NucleiShardRequest{
		FlowID: "nuclei.exposure-shard", TemplateDir: dir,
		TargetURL: "http://127.0.0.1:8080", Rate: 5,
		Timeout: 60 * time.Second, Severity: "info,low,medium",
		ListDir: listDir,
	})
	if err != nil {
		t.Fatalf("plan: %v", err)
	}
	if plan.Runnable != 24 {
		t.Errorf("exposure runnable = %d, want 24", plan.Runnable)
	}
	// Timeout commit: nothing done, next shard halved.
	if _, err := plan.Commit("timeout"); err != nil {
		t.Fatal(err)
	}
	if plan.Done != 0 {
		t.Errorf("timeout marked done=%d, want 0", plan.Done)
	}
	plan2, err := PlanNucleiMultiflowShard(NucleiShardRequest{
		FlowID: "nuclei.exposure-shard", TemplateDir: dir,
		TargetURL: "http://127.0.0.1:8080", Rate: 5,
		Timeout: 60 * time.Second, Severity: "info,low,medium",
		ListDir: listDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	if plan2.Budget != plan.Budget/2 {
		t.Errorf("after timeout budget = %d, want halved %d", plan2.Budget, plan.Budget/2)
	}
	// Clean commit: shard done, coverage advances.
	summary, err := plan2.Commit("clean")
	if err != nil {
		t.Fatal(err)
	}
	if plan2.Done != plan2.Dispatched || plan2.Done == 0 {
		t.Errorf("clean done=%d dispatched=%d", plan2.Done, plan2.Dispatched)
	}
	if !strings.Contains(summary, fmt.Sprintf("done=%d", plan2.Done)) {
		t.Errorf("summary lacks done count: %s", summary)
	}
	// Tech tags csv any-match: all fixture templates carry
	// exposure+misconfig; a wordpress tag matches none ->
	// named no-runnable, never an empty shard.
	_, err = PlanNucleiMultiflowShard(NucleiShardRequest{
		FlowID: "nuclei.tech-shard", TemplateDir: dir,
		TargetURL: "http://127.0.0.1:8080", Rate: 5,
		Timeout: 300 * time.Second, Tags: "wordpress",
		ListDir: listDir,
	})
	if err == nil {
		t.Error("wordpress tech shard planned with 0 matching templates, want named refusal")
	}
	plan3, err := PlanNucleiMultiflowShard(NucleiShardRequest{
		FlowID: "nuclei.tech-shard", TemplateDir: dir,
		TargetURL: "http://127.0.0.1:8080", Rate: 5,
		Timeout: 300 * time.Second, Tags: "wordpress,exposure",
		ListDir: listDir,
	})
	if err != nil {
		t.Fatalf("any-match tags plan: %v", err)
	}
	if plan3.Runnable != 40 {
		t.Errorf("any-match runnable = %d, want 40", plan3.Runnable)
	}
}
