package external

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// C1/C3: filter reason breakdown exact, sums to filtered, and
// the 995/994/1 coverage line + warning reconstruct from counts.
func TestNucleiCoverageTruthLaneD(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(NucleiStateDirEnv, t.TempDir())
	write := func(rel, body string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tmpl := func(sev, tags, proto string) string {
		return "id: x\ninfo:\n  severity: " + sev + "\n  tags: " + tags + "\n" + proto + ":\n  - method: GET\n"
	}
	write("http/a.yaml", tmpl("high", "exposure", "http"))         // runnable
	write("http/b.yaml", tmpl("low", "exposure", "http"))          // severity:low
	write("http/c.yaml", tmpl("high", "intrusive", "http"))        // excluded-tag:intrusive
	write("http/d.yaml", tmpl("high", "dast", "http"))             // dast
	write("headless/e.yaml", tmpl("high", "exposure", "headless")) // excluded-dir:headless
	write("http/f.yaml", tmpl("high", "other", "http"))            // tag-mismatch

	f := nucleiTemplateFilter{Severity: "high", Tag: "exposure"}
	runnable, _, raw, reasons, err := enumerateRunnableNucleiTemplates(dir, f)
	if err != nil {
		t.Fatal(err)
	}
	if raw != 6 || len(runnable) != 1 {
		t.Fatalf("raw=%d runnable=%d want 6/1 (%v)", raw, len(runnable), runnable)
	}
	want := map[string]int{
		"severity:low": 1, "excluded-tag:intrusive": 1, "dast": 1,
		"excluded-dir:headless": 1, "tag-mismatch": 1,
	}
	sum := 0
	for k, v := range reasons {
		sum += v
		if want[k] != v {
			t.Fatalf("reason %s=%d want %d (all: %v)", k, v, want[k], reasons)
		}
	}
	if sum != raw-len(runnable) {
		t.Fatalf("reasons sum=%d want filtered=%d", sum, raw-len(runnable))
	}

	// Live-run shape: 995 selected, 994 filtered, 1 runnable.
	line := nucleiCoverageLine(995, 994, 1, 1, 0, map[string]int{"severity:low": 994})
	for _, wantSub := range []string{"995 selected", "994 filtered", "severity:low=994",
		"1 runnable", "0 finding(s)", "COVERAGE-WARNING"} {
		if !strings.Contains(line, wantSub) {
			t.Fatalf("coverage line missing %q: %s", wantSub, line)
		}
	}
	if w := nucleiCoverageWarning(995, 500); w != "" {
		t.Fatalf("healthy runnable ratio warned: %q", w)
	}
	if w := nucleiCoverageWarning(1, 1); !strings.Contains(w, "COVERAGE-WARNING") {
		t.Fatalf("1-template warning missing: %q", w)
	}
}
