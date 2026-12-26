package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// NEXT21 regression (CONSENT-YES live shape): hunt1 nuclei
// blocked "not installed", hunt2 same run dir resume-skip
// after consent install. Registry row must not stay blocked
// not-installed.
func TestNucleiStaleBlockedSupersededNext21(t *testing.T) {
	dir := t.TempDir()
	tr := strings.Join([]string{
		`{"id":"tool-1","ts":"2026-12-26T10:26:08Z","tool":"nuclei","module":"tools_nuclei","status":"blocked","reason":"nuclei not installed - run shikari tools install nuclei","argv":["nuclei"],"exit_code":-1}`,
		`{"id":"tool-2","ts":"2026-12-26T10:37:36Z","tool":"nuclei","module":"tools_nuclei","status":"skipped","reason":"scheduler resume: shard already done in this run dir, not re-run","argv":["nuclei"],"exit_code":-1}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "toolruns.jsonl"), []byte(tr), 0o600); err != nil {
		t.Fatal(err)
	}
	rows := buildRegistryAccounting(&bundleModel{}, loadRunJournal(dir))
	for _, r := range rows {
		if r.ID == "nuclei" {
			if r.Status == "blocked" || strings.Contains(r.Reason, "not installed - run") {
				t.Fatalf("nuclei row stale blocked: %+v", r)
			}
			if r.Status != "skipped" || !strings.Contains(r.Reason, "supersedes earlier blocked not-installed") {
				t.Fatalf("nuclei row = %+v, want skipped superseding", r)
			}
			return
		}
	}
	t.Fatal("nuclei row missing")
}

// Old run dir (no resume record journaled) + snapshot says
// installed: row reconciles to skipped, never not-installed.
func TestNucleiSnapshotReconcileNext21(t *testing.T) {
	dir := t.TempDir()
	tr := `{"id":"tool-1","ts":"2026-12-26T10:26:08Z","tool":"nuclei","module":"tools_nuclei","status":"blocked","reason":"nuclei not installed - run shikari tools install nuclei","argv":["nuclei"],"exit_code":-1}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "toolruns.jsonl"), []byte(tr), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &bundleModel{Resolution: &resolutionSnapshot{
		Present: map[string]bool{"nuclei": true},
		Missing: map[string]bool{},
		Source:  "install-consent.json",
	}}
	rows := buildRegistryAccounting(m, loadRunJournal(dir))
	for _, r := range rows {
		if r.ID == "nuclei" {
			if r.Status != "skipped" || !strings.Contains(r.Reason, "installed/resolved during this hunt") {
				t.Fatalf("nuclei row = %+v, want skipped snapshot reconcile", r)
			}
			return
		}
	}
	t.Fatal("nuclei row missing")
}

// Still missing (latest record also blocked not-installed):
// blocked row stays -- supersede must not invent coverage.
func TestNucleiStillMissingStaysBlockedNext21(t *testing.T) {
	dir := t.TempDir()
	tr := strings.Join([]string{
		`{"id":"tool-1","ts":"2026-12-26T10:26:08Z","tool":"nuclei","module":"tools_nuclei","status":"blocked","reason":"nuclei not installed","argv":["nuclei"],"exit_code":-1}`,
		`{"id":"tool-2","ts":"2026-12-26T11:26:08Z","tool":"nuclei","module":"tools_nuclei","status":"blocked","reason":"nuclei not installed","argv":["nuclei"],"exit_code":-1}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "toolruns.jsonl"), []byte(tr), 0o600); err != nil {
		t.Fatal(err)
	}
	rows := buildRegistryAccounting(&bundleModel{}, loadRunJournal(dir))
	for _, r := range rows {
		if r.ID == "nuclei" {
			if r.Status != "blocked" {
				t.Fatalf("still-missing nuclei row = %+v, want blocked", r)
			}
			return
		}
	}
	t.Fatal("nuclei row missing")
}
