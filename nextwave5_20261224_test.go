package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNextwave5Sections(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "auth-surface.json"), []byte(`{"live_sessions":0,"raw_unauth_401_403":7518,"distinct_patterns":3,"patterns":[{"pattern":"/api/v1/users/{id}"},{"pattern":"/static/app.js"},{"pattern":"/avatar/x.png"}],"idor_plan":[{}]}`), 0644)
	os.WriteFile(filepath.Join(dir, "checkpoints.jsonl"), []byte("{\"step\":\"hunt\",\"item\":\"a01\",\"status\":\"done\"}\n{\"step\":\"hunt\",\"item\":\"ext\",\"status\":\"degraded\",\"detail\":\"budget\"}\n"), 0644)
	m := &bundleModel{RunDir: dir, Registry: []registryRow{
		{ID: "massdns", Status: "blocked", Reason: "linux-only WSL missing"},
		{ID: "whatweb", Status: "failed", Reason: "exit 1 invalid argv"},
	}, Rejected: []bundleFinding{{ID: "C1", Severity: "Info", Title: "header presence", Status: "rejected"}},
		NeedsReview: []bundleFinding{{ID: "C2", Severity: "Info", Title: "SSRF lead", Module: "h07_ssrf", Status: "needs-review"}}}
	out := fiveIssueSectionsMD(m)
	for _, want := range []string{"Auth readiness", "cannot-run:session", "api-like=1", "static=2",
		"checkpoints distinct", "degraded=1", "WSL", "massdns", "Secret-output proof",
		"Validation and chains", "tier", "note=1", "lead=1", "chains distinct=22", "probe plan"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
	if candidateTier(bundleFinding{Severity: "Info", Title: "SSRF"}) != "lead" {
		t.Fatal("info-but-testable must be lead")
	}
}
