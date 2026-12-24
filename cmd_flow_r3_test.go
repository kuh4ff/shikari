package main

// cmd_flow_r3_test.go — R3 dispatch + flag tests (PQ-4/PQ-5).
//
// Regression cover for both modes: R3 mode engages when ANY
// of --flows / --learn / --mark-refresh is present (and
// never needs --safe); DAG mode otherwise, UNCHANGED, still
// requiring --safe.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsR3FlowMode(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"--learn"}, true},
		{[]string{"--run-dir", "d", "--learn"}, true},
		{[]string{"--flows", "f.json"}, true},
		{[]string{"--flows=f.json"}, true},
		{[]string{"--mark-refresh", "req-1"}, true},
		{[]string{"--mark-refresh=req-1"}, true},
		{[]string{"--targets", "x", "--safe"}, false},
		{[]string{"--target", "example.com", "--safe"}, false},
		{[]string{"--safe"}, false},
		{[]string{}, false},
	}
	for _, tc := range cases {
		if got := isR3FlowMode(tc.args); got != tc.want {
			t.Errorf("isR3FlowMode(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}

func TestParseR3FlagsDefaults(t *testing.T) {
	f, err := parseR3Flags([]string{"--run-dir", "runs/2026-12-01-abc", "--learn"})
	if err != nil {
		t.Fatalf("parseR3Flags: %v", err)
	}
	if f.runDir != "runs/2026-12-01-abc" {
		t.Errorf("runDir = %q", f.runDir)
	}
	if !f.learn {
		t.Errorf("learn = false, want true")
	}
	if f.approved {
		t.Errorf("approved = true, want false (default)")
	}
	// Think time defaults to R2's 1500 ms (R2 owns it).
	if f.thinkTime != 1500 {
		t.Errorf("thinkTime = %d, want 1500 (R2 default)", f.thinkTime)
	}
	if f.markMode {
		t.Errorf("markMode = true, want false")
	}
}

func TestParseR3FlagsMissingRunDir(t *testing.T) {
	if _, err := parseR3Flags([]string{"--learn"}); err == nil {
		t.Errorf("parseR3Flags without --run-dir succeeded, want an error naming --run-dir")
	} else if !strings.Contains(err.Error(), "--run-dir") {
		t.Errorf("error = %q, want it to name --run-dir", err.Error())
	}
}

func TestParseR3FlagsMarkRefresh(t *testing.T) {
	// Space-separated IDs, comma-separated IDs, and the
	// --flag=value form all parse to the same list.
	f, err := parseR3Flags([]string{"--run-dir", "d", "--mark-refresh", "req-1,req-2", "req-3"})
	if err != nil {
		t.Fatalf("parseR3Flags: %v", err)
	}
	if !f.markMode {
		t.Errorf("markMode = false, want true")
	}
	want := []string{"req-1", "req-2", "req-3"}
	if len(f.markIDs) != len(want) {
		t.Fatalf("markIDs = %v, want %v", f.markIDs, want)
	}
	for i, id := range want {
		if f.markIDs[i] != id {
			t.Errorf("markIDs[%d] = %q, want %q", i, f.markIDs[i], id)
		}
	}
	f2, err := parseR3Flags([]string{"--run-dir", "d", "--mark-refresh=req-1,req-2"})
	if err != nil {
		t.Fatalf("parseR3Flags (= form): %v", err)
	}
	if len(f2.markIDs) != 2 || f2.markIDs[0] != "req-1" || f2.markIDs[1] != "req-2" {
		t.Errorf("markIDs (= form) = %v, want [req-1 req-2]", f2.markIDs)
	}
	// A bare --mark-refresh with no IDs is an error.
	if _, err := parseR3Flags([]string{"--run-dir", "d", "--mark-refresh"}); err == nil {
		t.Errorf("bare --mark-refresh succeeded, want an error")
	}
}

func TestParseR3FlagsThinkTime(t *testing.T) {
	f, err := parseR3Flags([]string{"--run-dir", "d", "--learn", "--think-time-ms", "0"})
	if err != nil {
		t.Fatalf("parseR3Flags (0): %v", err)
	}
	if f.thinkTime != 0 {
		t.Errorf("thinkTime = %d, want 0 (0 permitted)", f.thinkTime)
	}
	if _, err := parseR3Flags([]string{"--run-dir", "d", "--think-time-ms", "-5"}); err == nil {
		t.Errorf("negative --think-time-ms succeeded, want rejection")
	}
	if _, err := parseR3Flags([]string{"--run-dir", "d", "--think-time-ms", "fast"}); err == nil {
		t.Errorf("non-numeric --think-time-ms succeeded, want rejection")
	}
}

func TestParseR3FlagsFlowsNeedsFile(t *testing.T) {
	if _, err := parseR3Flags([]string{"--run-dir", "d", "--flows"}); err == nil {
		t.Errorf("bare --flows succeeded, want an error naming a file")
	}
	f, err := parseR3Flags([]string{"--run-dir", "d", "--flows", "flows.json", "--approve"})
	if err != nil {
		t.Fatalf("parseR3Flags: %v", err)
	}
	if f.flowsFile != "flows.json" || !f.approved {
		t.Errorf("flowsFile/approved = %q/%v, want flows.json/true", f.flowsFile, f.approved)
	}
}

// TestCmdFlowR3ModeRequiresRunDirNotSafe: an R3 invocation
// without --run-dir errors about --run-dir, never about
// --safe (R3 mode does not need --safe).
func TestCmdFlowR3ModeRequiresRunDirNotSafe(t *testing.T) {
	err := cmdFlow([]string{"--learn"})
	if err == nil {
		t.Fatalf("cmdFlow(--learn) succeeded, want an error")
	}
	if !strings.Contains(err.Error(), "--run-dir") {
		t.Errorf("error = %q, want it to name --run-dir", err.Error())
	}
	if strings.Contains(err.Error(), "--safe") {
		t.Errorf("error = %q, want no --safe mention in R3 mode", err.Error())
	}
}

// TestCmdFlowDAGStillRequiresSafe: the DAG path is
// UNCHANGED — no --safe, no run.
func TestCmdFlowDAGStillRequiresSafe(t *testing.T) {
	err := cmdFlow([]string{"--targets", "targets.txt"})
	if err == nil {
		t.Fatalf("cmdFlow DAG without --safe succeeded, want an error")
	}
	if !strings.Contains(err.Error(), "--safe") {
		t.Errorf("error = %q, want it to name --safe", err.Error())
	}
}

// TestCmdFlowMarkModeWritesFile: mark mode validates the
// IDs against this run's requests.jsonl, writes
// refresh-macro.json, and sends nothing.
func TestCmdFlowMarkModeWritesFile(t *testing.T) {
	dir := t.TempDir()
	reqs := "{\"id\":\"req-a\",\"method\":\"POST\",\"url\":\"https://example.test/api/login\",\"path\":\"/api/login\"}\n" +
		"{\"id\":\"req-b\",\"method\":\"GET\",\"url\":\"https://example.test/api/objects\",\"path\":\"/api/objects\"}\n"
	if err := os.WriteFile(filepath.Join(dir, "requests.jsonl"), []byte(reqs), 0o600); err != nil {
		t.Fatalf("write requests.jsonl: %v", err)
	}
	if err := cmdFlow([]string{"--run-dir", dir, "--mark-refresh", "req-a"}); err != nil {
		t.Fatalf("cmdFlow mark mode: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "refresh-macro.json"))
	if err != nil {
		t.Fatalf("refresh-macro.json not written: %v", err)
	}
	if !strings.Contains(string(raw), "req-a") {
		t.Errorf("refresh-macro.json = %s, want it to contain req-a", raw)
	}
	// A foreign ID is rejected, and the file is untouched.
	if err := cmdFlow([]string{"--run-dir", dir, "--mark-refresh", "req-nope"}); err == nil {
		t.Errorf("mark mode accepted a foreign request ID, want rejection")
	}
}

func TestFlowUsageDocumentsR3(t *testing.T) {
	for _, want := range []string{"--learn", "--flows", "--mark-refresh", "--run-dir", "--approve", "flows.json", "flow-candidates.md", "payment"} {
		if !strings.Contains(flowUsage, want) {
			t.Errorf("flowUsage does not mention %q", want)
		}
	}
	// The three flow(s).json files are distinguished (PQ-15):
	// the run dir's flows.json, the --flows input file, and
	// replay/flow-<run-id>.json.
	for _, want := range []string{"flows.json", "replay/flow-"} {
		if !strings.Contains(flowUsage, want) {
			t.Errorf("flowUsage does not distinguish %q", want)
		}
	}
}

func TestCommandHelpFlowDocumentsR3(t *testing.T) {
	help, ok := commandHelp["flow"]
	if !ok {
		t.Fatalf("commandHelp has no \"flow\" entry")
	}
	for _, want := range []string{"--learn", "--flows", "--mark-refresh", "--run-dir", "flows.json"} {
		if !strings.Contains(help, want) {
			t.Errorf("commandHelp[\"flow\"] does not mention %q", want)
		}
	}
}
