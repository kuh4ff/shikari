package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The `shikari api` flag set (R8): every flag the command
// accepts must be parsed here and documented in the commandHelp
// "api" entry. If a flag is added to cmdAPI, add it to both
// tests below.
func TestParseAPIFlagsFull(t *testing.T) {
	f, err := parseAPIFlags([]string{
		"--run-dir", "runs/abc", "--out", "runs/abc-out", "--approve",
		"--dry-run", "--graphql", "--mass-assign", "--version-diff", "--rest",
		"--think-time-ms", "250", "--limit", "10",
		"--session-a", "runs/abc/sessions/a.json", "--session-b", "runs/abc/sessions/b.json",
	})
	if err != nil {
		t.Fatalf("parseAPIFlags: %v", err)
	}
	if f.runDir != "runs/abc" || f.outDir != "runs/abc-out" {
		t.Fatalf("runDir=%q outDir=%q, want runs/abc / runs/abc-out", f.runDir, f.outDir)
	}
	if !f.approved || !f.dryRun || !f.graphql || !f.massAssign || !f.versionDiff || !f.rest {
		t.Fatal("a flag parsed false that was passed")
	}
	if f.thinkMs != 250 || f.limit != 10 {
		t.Fatalf("thinkMs=%d limit=%d, want 250 / 10", f.thinkMs, f.limit)
	}
	if f.sessionA != "runs/abc/sessions/a.json" || f.sessionB != "runs/abc/sessions/b.json" {
		t.Fatalf("sessionA=%q sessionB=%q, want the two session files", f.sessionA, f.sessionB)
	}
}

func TestParseAPIFlagsDefaults(t *testing.T) {
	// No arm flag = all four arms; --think-time-ms defaults
	// to 1500 (R2 owns the flag name + default); --limit
	// defaults to 0 (all recorded requests).
	f, err := parseAPIFlags([]string{"--run-dir", "runs/abc"})
	if err != nil {
		t.Fatalf("parseAPIFlags: %v", err)
	}
	if f.approved || f.dryRun {
		t.Fatal("approve/dry-run must default false")
	}
	if !f.graphql || !f.massAssign || !f.versionDiff || !f.rest {
		t.Fatal("no arm flag must select all four arms")
	}
	if f.thinkMs != 1500 || f.limit != 0 {
		t.Fatalf("thinkMs=%d limit=%d, want 1500 / 0", f.thinkMs, f.limit)
	}
	if got := apiArmsList(f); got != "graphql, mass-assign, version-diff, rest" {
		t.Errorf("apiArmsList(default) = %q", got)
	}
}

func TestParseAPIFlagsSingleArm(t *testing.T) {
	f, err := parseAPIFlags([]string{"--run-dir", "runs/abc", "--graphql"})
	if err != nil {
		t.Fatalf("parseAPIFlags: %v", err)
	}
	if !f.graphql || f.massAssign || f.versionDiff || f.rest {
		t.Fatal("one arm flag must select only that arm")
	}
	if got := apiArmsList(f); got != "graphql" {
		t.Errorf("apiArmsList(graphql-only) = %q", got)
	}
}

func TestParseAPIFlagsRejectsBadValues(t *testing.T) {
	for _, args := range [][]string{
		{"--run-dir", "runs/abc", "--think-time-ms", "-1"},
		{"--run-dir", "runs/abc", "--think-time-ms", "abc"},
		{"--run-dir", "runs/abc", "--limit", "-5"},
		{"--run-dir", "runs/abc", "--limit", "x"},
	} {
		if _, err := parseAPIFlags(args); err == nil {
			t.Errorf("parseAPIFlags(%v) accepted a bad value", args)
		}
	}
}

func TestCmdAPIRequiresRunDir(t *testing.T) {
	// No --run-dir: cmdAPI fails before touching the scope
	// file or the network.
	if err := cmdAPI([]string{}); err == nil || !strings.Contains(err.Error(), "--run-dir") {
		t.Fatalf("cmdAPI with no --run-dir: err=%v, want a --run-dir error", err)
	}
}

func TestCmdAPIMassAssignNeedsApprove(t *testing.T) {
	// An explicitly requested mass-assignment arm without
	// --approve is refused before the scope is loaded or
	// anything is sent; with --approve it proceeds past
	// the gate (it then fails only on the missing run dir,
	// never on the gate).
	dir := t.TempDir()
	runDir := filepath.Join(dir, "runs", "abc")
	if err := cmdAPI([]string{"--run-dir", runDir, "--mass-assign"}); err == nil || !strings.Contains(err.Error(), "--approve") {
		t.Fatalf("cmdAPI --mass-assign without --approve: err=%v, want a --approve refusal", err)
	}
	if err := cmdAPI([]string{"--run-dir", runDir, "--mass-assign", "--approve"}); err == nil || strings.Contains(err.Error(), "--approve") {
		t.Fatalf("cmdAPI --mass-assign with --approve: err=%v, want a non-gate error", err)
	}
}

func TestCmdAPIDefaultArmsDoNotRefuseGate(t *testing.T) {
	// No arm flag + no --approve must NOT refuse at the
	// gate: the CLI passes all four arms through and the
	// engine records the gated arms as refused. Here the
	// run dir does not exist, so the failure must be the
	// engine's missing-requests error, never a --approve
	// refusal.
	dir := t.TempDir()
	runDir := filepath.Join(dir, "runs", "abc")
	if err := cmdAPI([]string{"--run-dir", runDir}); err == nil || strings.Contains(err.Error(), "--approve") {
		t.Fatalf("cmdAPI no-flag without --approve: err=%v, want a non-gate error", err)
	}
}

func TestCmdAPIDryRunSendsNothing(t *testing.T) {
	// Fixture run dir: one recorded GET at a closed
	// loopback port (127.0.0.1:9 — nothing listens there).
	// In --dry-run the engine must send nothing, so the
	// run succeeds even though the recorded target is
	// unreachable; any send attempt would fail fast
	// against the closed port.
	dir := t.TempDir()
	t.Chdir(dir)
	scope := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\n"
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatalf("write scope.yaml: %v", err)
	}
	runDir := filepath.Join(dir, "runs", "abc")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatalf("mkdir run dir: %v", err)
	}
	reqs := "{\"id\":\"req-1\",\"method\":\"GET\",\"url\":\"http://127.0.0.1:9/api/user\",\"host\":\"127.0.0.1\",\"path\":\"/api/user\"}\n"
	if err := os.WriteFile(filepath.Join(runDir, "requests.jsonl"), []byte(reqs), 0o600); err != nil {
		t.Fatalf("write requests.jsonl: %v", err)
	}
	if err := cmdAPI([]string{"--run-dir", runDir, "--dry-run", "--approve"}); err != nil {
		t.Fatalf("cmdAPI --dry-run: %v (a dry run must send nothing and succeed)", err)
	}
}

func TestAPIHelpDocumentsEveryFlag(t *testing.T) {
	help, ok := commandHelp["api"]
	if !ok {
		t.Fatal("commandHelp has no \"api\" entry — `shikari api --help` would fail")
	}
	for _, flag := range []string{
		"--graphql", "--mass-assign", "--version-diff", "--rest",
		"--run-dir", "--out", "--scope", "--approve", "--dry-run",
		"--think-time-ms", "--limit", "--session-a", "--session-b",
	} {
		if !strings.Contains(help, flag) {
			t.Errorf("api help does not document %s", flag)
		}
	}
	for _, want := range []string{"mass-assignment", "GraphQL", "version", "--approve"} {
		if !strings.Contains(help, want) {
			t.Errorf("api help does not mention %q", want)
		}
	}
}
