package main

import (
	"strings"
	"testing"
)

// The `shikari diff` flag set (R4): every flag the command
// accepts must be parsed here and documented in the commandHelp
// "diff" entry. If a flag is added to cmdDiff, add it to both
// tests below.
func TestParseDiffFlagsFull(t *testing.T) {
	runDir, outDir, approved, dryRun, stored, paramMine, cachePoison, oastArm, thinkMs, limit, err := parseDiffFlags([]string{
		"--run-dir", "runs/abc", "--out", "runs/abc-out", "--approve",
		"--dry-run", "--stored", "--param-mine", "--cache-poison", "--oast",
		"--think-time-ms", "250", "--limit", "10",
	})
	if err != nil {
		t.Fatalf("parseDiffFlags: %v", err)
	}
	if runDir != "runs/abc" || outDir != "runs/abc-out" {
		t.Fatalf("runDir=%q outDir=%q, want runs/abc / runs/abc-out", runDir, outDir)
	}
	if !approved || !dryRun || !stored || !paramMine || !cachePoison || !oastArm {
		t.Fatal("a flag parsed false that was passed")
	}
	if thinkMs != 250 || limit != 10 {
		t.Fatalf("thinkMs=%d limit=%d, want 250 / 10", thinkMs, limit)
	}
}

func TestParseDiffFlagsDefaults(t *testing.T) {
	_, _, approved, dryRun, _, _, _, _, thinkMs, limit, err := parseDiffFlags([]string{"--run-dir", "runs/abc"})
	if err != nil {
		t.Fatalf("parseDiffFlags: %v", err)
	}
	if approved || dryRun {
		t.Fatal("approve/dry-run must default false")
	}
	// --think-time-ms default 1500 (R2 owns the flag name +
	// default); --limit default 0 (all recorded requests).
	if thinkMs != 1500 || limit != 0 {
		t.Fatalf("thinkMs=%d limit=%d, want 1500 / 0", thinkMs, limit)
	}
}

func TestParseDiffFlagsRejectsBadValues(t *testing.T) {
	for _, args := range [][]string{
		{"--run-dir", "runs/abc", "--think-time-ms", "-1"},
		{"--run-dir", "runs/abc", "--think-time-ms", "abc"},
		{"--run-dir", "runs/abc", "--limit", "-5"},
		{"--run-dir", "runs/abc", "--limit", "x"},
	} {
		if _, _, _, _, _, _, _, _, _, _, err := parseDiffFlags(args); err == nil {
			t.Errorf("parseDiffFlags(%v) accepted a bad value", args)
		}
	}
}

func TestCmdDiffRequiresRunDir(t *testing.T) {
	// No --run-dir: cmdDiff fails before touching the scope
	// file or the network.
	if err := cmdDiff([]string{}); err == nil || !strings.Contains(err.Error(), "--run-dir") {
		t.Fatalf("cmdDiff with no --run-dir: err=%v, want a --run-dir error", err)
	}
}

func TestDiffHelpDocumentsEveryFlag(t *testing.T) {
	help, ok := commandHelp["diff"]
	if !ok {
		t.Fatal("commandHelp has no \"diff\" entry — `shikari diff --help` would fail")
	}
	for _, flag := range []string{
		"--run-dir", "--out", "--approve", "--dry-run", "--stored",
		"--param-mine", "--cache-poison", "--oast", "--think-time-ms", "--limit",
	} {
		if !strings.Contains(help, flag) {
			t.Errorf("diff help does not document %s", flag)
		}
	}
	for _, want := range []string{"two", "signal", "not configured", "normalisation"} {
		if !strings.Contains(strings.ToLower(help), want) {
			t.Errorf("diff help does not mention %q", want)
		}
	}
}
