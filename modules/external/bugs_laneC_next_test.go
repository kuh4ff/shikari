package external

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/tools"
)

// Bugs lane C (next): gitleaks clean scan journals done with
// parsed=0 (was degraded-empty: findings go to --report-path,
// stdout is empty by design), and a leaks-found scan journals
// done with parsed>=1 and raw exit 1 (was failed).
func TestBugsLaneCGitleaksJournalTruth(t *testing.T) {
	path, _, ok := tools.Resolve("gitleaks")
	if !ok {
		t.Skip("gitleaks not installed")
	}
	if why := tools.CapabilityError("gitleaks", path); why != "" {
		t.Skip("gitleaks binary incapable (named env skip lane-suitefix-C): " + why)
	}
	run := func(t *testing.T, content string) ([]secretHit, core.ToolRun) {
		t.Helper()
		stage := t.TempDir()
		if err := os.WriteFile(filepath.Join(stage, "config"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		capDir := t.TempDir()
		if err := core.StartCapture(capDir); err != nil {
			t.Fatal(err)
		}
		hits, err := runGitleaksDetect(stage, nil)
		core.StopCapture()
		if err != nil {
			t.Fatalf("runGitleaksDetect: %v", err)
		}
		data, err := os.ReadFile(filepath.Join(capDir, "toolruns.jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			var tr core.ToolRun
			if err := json.Unmarshal([]byte(line), &tr); err != nil {
				t.Fatal(err)
			}
			if tr.Tool == "gitleaks" {
				return hits, tr
			}
		}
		t.Fatalf("no gitleaks journal record in %s", data)
		return nil, core.ToolRun{}
	}

	hits, tr := run(t, "nothing secret here\n")
	if len(hits) != 0 {
		t.Fatalf("clean stage hits=%d", len(hits))
	}
	if tr.Status != core.ToolStatusDone || tr.ParsedCount == nil || *tr.ParsedCount != 0 {
		t.Errorf("clean gitleaks journal = %+v, want done parsed=0", tr)
	}

	// Synthetic fake PAT shape (never a real credential).
	fake := "ghp_" + strings.Repeat("A1b2C3d4", 5)
	hits, tr = run(t, "token = "+fake+"\n")
	if len(hits) == 0 {
		t.Fatal("fake secret stage produced no hits")
	}
	if tr.Status != core.ToolStatusDone || tr.ExitCode != 1 || tr.ParsedCount == nil || *tr.ParsedCount < 1 {
		t.Errorf("leaks-found gitleaks journal = %+v, want done exit=1 parsed>=1", tr)
	}
	data, _ := json.Marshal(tr)
	if strings.Contains(string(data), fake) {
		t.Fatal("raw fake secret reached journal record")
	}
}

// Bugs lane C (next): trufflehog clean scan journals done with
// parsed=0 (was degraded-empty on empty NDJSON stdout).
func TestBugsLaneCTrufflehogCleanJournalTruth(t *testing.T) {
	if _, _, ok := tools.Resolve("trufflehog"); !ok {
		t.Skip("trufflehog not installed")
	}
	stage := t.TempDir()
	if err := os.WriteFile(filepath.Join(stage, "app.js"), []byte("console.log('clean');\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	capDir := t.TempDir()
	if err := core.StartCapture(capDir); err != nil {
		t.Fatal(err)
	}
	hits, _, err := runTrufflehogScan(stage, nil)
	core.StopCapture()
	if err != nil {
		t.Fatalf("runTrufflehogScan: %v", err)
	}
	if len(hits) != 0 {
		t.Fatalf("clean stage hits=%d", len(hits))
	}
	data, err := os.ReadFile(filepath.Join(capDir, "toolruns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var tr core.ToolRun
		if err := json.Unmarshal([]byte(line), &tr); err != nil {
			t.Fatal(err)
		}
		if tr.Tool == "trufflehog" {
			found = true
			if tr.Status != core.ToolStatusDone || tr.ParsedCount == nil || *tr.ParsedCount != 0 {
				t.Errorf("clean trufflehog journal = %+v, want done parsed=0", tr)
			}
		}
	}
	if !found {
		t.Fatalf("no trufflehog journal record in %s", data)
	}
}

// Bugs lane C (next): gf (grep missing on Windows -> exit 0
// empty + native fallback) and jsluice (empty NDJSON = proven
// 0) journal done with parsed counts, not degraded-empty.
func TestBugsLaneCGFAndJSLuiceJournalTruth(t *testing.T) {
	if _, _, ok := tools.Resolve("gf"); ok {
		if _, ok := gfPatternFile("xss"); ok {
			capDir := t.TempDir()
			if err := core.StartCapture(capDir); err != nil {
				t.Fatal(err)
			}
			matched, skip, err := runGFPattern("xss", []string{"https://example.com/search?q=1", "https://example.com/about"})
			core.StopCapture()
			if err != nil || skip != "" {
				t.Fatalf("runGFPattern skip=%q err=%v", skip, err)
			}
			if len(matched) == 0 {
				t.Fatal("gf xss pattern must match ?q= URL (binary or native fallback)")
			}
			data, _ := os.ReadFile(filepath.Join(capDir, "toolruns.jsonl"))
			if !strings.Contains(string(data), `"tool":"gf"`) || strings.Contains(string(data), "degraded-empty") {
				t.Fatalf("gf journal must be done/parsed, got %s", data)
			}
		}
	}
	if _, _, ok := tools.Resolve("jsluice"); ok {
		stage := t.TempDir()
		f := filepath.Join(stage, "app.js")
		if err := os.WriteFile(f, []byte("console.log('clean');\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		capDir := t.TempDir()
		if err := core.StartCapture(capDir); err != nil {
			t.Fatal(err)
		}
		out, err := runJSLuiceMode([]string{f}, "secrets", nil)
		core.StopCapture()
		if err != nil {
			t.Fatalf("runJSLuiceMode: %v", err)
		}
		_ = out
		data, _ := os.ReadFile(filepath.Join(capDir, "toolruns.jsonl"))
		if !strings.Contains(string(data), `"tool":"jsluice"`) || strings.Contains(string(data), "degraded-empty") {
			t.Fatalf("jsluice journal must be done/parsed, got %s", data)
		}
	}
}
