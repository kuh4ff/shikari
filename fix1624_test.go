package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fix1624: multiple names - unknown name fails loudly, nothing installs.
func TestFix1624ToolsInstallMultiUnknown(t *testing.T) {
	err := cmdToolsInstall([]string{"subfinder", "no-such-tool-xyz", "--yes"})
	if err == nil || !strings.Contains(err.Error(), "no-such-tool-xyz") {
		t.Fatalf("want loud unknown-name error, got %v", err)
	}
}

// fix1624: bare first-run PATH row uses doctor hisaab (launcher shim).
func TestFix1624DashboardPathLauncher(t *testing.T) {
	dir := t.TempDir()
	shim := filepath.Join(dir, "shikari")
	if err := os.WriteFile(shim, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	st := computeReadiness(t.TempDir())
	for _, r := range st.Rows {
		if r.ID == "path" {
			if r.Status != "PASS" {
				t.Fatalf("path row = %s (%s), want PASS via launcher shim", r.Status, r.Detail)
			}
			return
		}
	}
	t.Fatal("path row missing")
}
