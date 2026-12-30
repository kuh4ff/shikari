package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// NEXT162 fresh-user proof: `setup --ai-off` writes
// config/ai.yaml with enabled: false; the bare-start
// readiness AI row must say deterministic/WARN, never
// "provider configured" from mere file existence.
func TestNext162AIReadinessOffVsOn(t *testing.T) {
	aiRow := func(t *testing.T, aiYAML string) readinessRow {
		t.Helper()
		home := t.TempDir()
		if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(home, "config", "ai.yaml"), []byte(aiYAML), 0o600); err != nil {
			t.Fatal(err)
		}
		for _, r := range computeReadiness(home).Rows {
			if r.ID == "ai" {
				return r
			}
		}
		t.Fatal("ai readiness row missing")
		return readinessRow{}
	}

	off := aiRow(t, "enabled: false\n")
	if off.Status != "WARN" || strings.Contains(off.Detail, "provider configured") ||
		!strings.Contains(off.Detail, "enabled: false") {
		t.Fatalf("ai-off row must be WARN deterministic, got %+v", off)
	}

	on := aiRow(t, "enabled: true\n")
	if on.Status != "UNKNOWN" || !strings.Contains(on.Detail, "provider configured") {
		t.Fatalf("ai-on row must be UNKNOWN provider configured, got %+v", on)
	}
}
