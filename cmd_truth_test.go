package main

// Wave-2 Worker L: `shikari truth` must exit nonzero (return an
// error) when the plan is missing or H55 references are found.
// Before this, cmdTruth returned nil in both cases, so the update
// self-verify gate that trusts the truth exit code was toothless.

import (
	"os"
	"path/filepath"
	"testing"
)

func truthFixture(t *testing.T, withRef bool) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "plan"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plan", "04-TEST-ENGINE.md"),
		[]byte("# plan\nH36 H55 H60\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "modules", "h60_truth"), 0o755); err != nil {
		t.Fatal(err)
	}
	if withRef {
		if err := os.MkdirAll(filepath.Join(dir, "core"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "core", "wordlists.go"),
			[]byte("package core\nconst wl = \""+"Sec"+"Lists"+"/Discovery/Web-Content/common.txt\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestCmdTruthPlanMissingIsError(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := cmdTruth(nil); err == nil {
		t.Error("truth with no plan must return an error (nonzero exit), got nil")
	}
}

func TestCmdTruthH55RefsIsError(t *testing.T) {
	t.Chdir(truthFixture(t, true))
	if err := cmdTruth(nil); err == nil {
		t.Error("truth with H55 references found must return an error (nonzero exit), got nil")
	}
}

func TestCmdTruthCleanIsNil(t *testing.T) {
	t.Chdir(truthFixture(t, false))
	if err := cmdTruth(nil); err != nil {
		t.Errorf("clean truth must return nil, got %v", err)
	}
}
