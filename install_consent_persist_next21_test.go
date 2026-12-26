package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSavedInstallConsentNext21(t *testing.T) {
	home := t.TempDir()
	runDir := filepath.Join(home, "sessions", "s1")
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "config", "scope.yaml"),
		[]byte("target: example.com\nin_scope:\n  - example.com\nrate_limit: 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := saveInstallConsent(runDir, "prompt-yes", []string{"ffuf", "nuclei"}, 30<<20)
	if p == "" || !strings.HasSuffix(p, filepath.Join("config", savedInstallConsentFile)) {
		t.Fatalf("save path = %q", p)
	}
	saved, loadedPath := loadSavedInstallConsent(runDir)
	if saved == nil || loadedPath != p || len(saved.Tools) != 2 {
		t.Fatalf("loaded = %+v %q", saved, loadedPath)
	}
	covered, remainder := savedCoverage(saved, []string{"ffuf", "dalfox"})
	if strings.Join(covered, ",") != "ffuf" || strings.Join(remainder, ",") != "dalfox" {
		t.Fatalf("coverage covered=%v remainder=%v (new name must re-ask)", covered, remainder)
	}
	// Union on second Yes.
	saveInstallConsent(runDir, "prompt-yes", []string{"dalfox"}, 15<<20)
	saved, _ = loadSavedInstallConsent(runDir)
	if len(saved.Tools) != 3 {
		t.Fatalf("union tools = %v", saved.Tools)
	}
	// Forget revokes.
	removed := forgetSavedInstallConsent(runDir)
	if len(removed) != 1 {
		t.Fatalf("removed = %v", removed)
	}
	if saved, _ := loadSavedInstallConsent(runDir); saved != nil {
		t.Fatalf("saved survived forget: %+v", saved)
	}
	// Corrupt record: ignored, never assumed.
	bad := filepath.Join(home, "config", savedInstallConsentFile)
	if err := os.WriteFile(bad, []byte("{nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	if saved, _ := loadSavedInstallConsent(runDir); saved != nil {
		t.Fatalf("corrupt saved consent applied: %+v", saved)
	}
}
