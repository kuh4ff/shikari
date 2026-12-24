package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Deepwave: auto pipeline abort pattern (hunt error ate
// validate+report; validate error ate report; discover
// error ate everything with a partial inventory present).
func TestDeepwaveAutoContinueAfterPhase(t *testing.T) {
	err := errors.New("boom")
	cases := []struct {
		phase    string
		err      error
		artifact bool
		want     bool
	}{
		{"discover", err, true, true},
		{"discover", err, false, false},
		{"hunt", err, true, true},
		{"hunt", err, false, false},
		{"validate", err, false, true},
		{"report", err, true, false},
		{"hunt", nil, false, true},
	}
	for _, tc := range cases {
		if got := autoContinueAfterPhase(tc.phase, tc.err, tc.artifact); got != tc.want {
			t.Fatalf("autoContinueAfterPhase(%q,%v,%v)=%v want %v", tc.phase, tc.err, tc.artifact, got, tc.want)
		}
	}
}

// Bridge exploit choke covers credential/exploit tools too:
// a payloads-only approval never confirms them.
func TestDeepwaveExploitClassTools(t *testing.T) {
	for _, tool := range []string{"sqlmap", "ghauri", "commix", "metasploit", "msfconsole", "xsser", "hydra", "hashcat", "john", "zaproxy", "swaks"} {
		if !exploitClassTool(tool) {
			t.Fatalf("%s not in exploit class choke", tool)
		}
	}
	for _, tool := range []string{"nmap", "httpx", "katana", "nuclei"} {
		if exploitClassTool(tool) {
			t.Fatalf("%s wrongly in exploit class choke", tool)
		}
	}
}

// Corrupt findings.json must not render a clean empty
// report (jhootha empty).
func TestDeepwaveReportCorruptFindingsRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "findings.json"), []byte("{corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	err := cmdReport([]string{"--run", dir, "--format", "md"})
	if err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("corrupt findings report err = %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "reports", "report.md")); serr == nil {
		t.Fatal("report.md written despite corrupt findings")
	}
	// Unknown format refused before any write.
	dir2 := t.TempDir()
	if err := cmdReport([]string{"--run", dir2, "--format", "md,bogus"}); err == nil {
		t.Fatal("bogus format accepted")
	}
	if _, serr := os.Stat(filepath.Join(dir2, "reports", "report.md")); serr == nil {
		t.Fatal("partial report written before bogus format refusal")
	}
}
