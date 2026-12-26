package tools

// NEXT23 Lane A pins: free-space ancestor walk + pipelines
// ffuf argv bounded everywhere.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExistingAncestorDirNext23(t *testing.T) {
	root := t.TempDir()
	// Fresh HOME shape: ~/.local/share/shikari/tools, none of
	// the last three levels exist yet.
	deep := filepath.Join(root, ".local", "share", "shikari", "tools")
	if got := existingAncestorDir(deep); got != root {
		t.Errorf("existingAncestorDir(%q) = %q, want %q", deep, got, root)
	}
	if got := existingAncestorDir(root); got != root {
		t.Errorf("existing dir = %q, want itself", got)
	}
	mid := filepath.Join(root, "a")
	if err := os.MkdirAll(mid, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := existingAncestorDir(filepath.Join(mid, "b", "c")); got != mid {
		t.Errorf("nearest ancestor = %q, want %q", got, mid)
	}
	// Free bytes on the ancestor must succeed (status line).
	if _, err := diskFreeBytes(existingAncestorDir(deep)); err != nil {
		t.Errorf("diskFreeBytes(ancestor): %v", err)
	}
}

// Every ffuf invocation in pipelines.json is bounded:
// -noninteractive (no stdin-console wait) + -maxtime.
func TestPipelinesFfufBoundedNext23(t *testing.T) {
	p, err := LoadPipelines()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, tool := range p.Tools {
		if tool.Name != "ffuf" {
			continue
		}
		for _, inv := range tool.Invocations {
			found++
			joined := strings.Join(inv.Argv, " ")
			if !strings.Contains(joined, "-noninteractive") || !strings.Contains(joined, "-maxtime") {
				t.Errorf("ffuf %s/%s argv unbounded: %q", inv.Phase, inv.Variant, joined)
			}
		}
	}
	if found != 3 {
		t.Errorf("ffuf invocations %d, want 3 distinct", found)
	}
}
