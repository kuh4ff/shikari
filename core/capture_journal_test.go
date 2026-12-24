package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Lane A: full stdout beyond the excerpt cap lands in an
// artifact with hash; skipped/timeout tools are journal rows.
func TestCaptureJournalArtifactAndSkip(t *testing.T) {
	dir := t.TempDir()
	if err := StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("port 443 open token=CANARY_BIG_987654\n", 3000) // >32KiB
	RecordToolRun(ToolRun{Tool: "nmap", Argv: []string{"nmap", "lab.example.test"},
		ExitCode: 0, DurationMS: 1200, StdoutExcerpt: big})
	RecordToolRun(ToolRun{Tool: "dalfox", Argv: []string{"dalfox"},
		ExitCode: -1, Error: "context deadline exceeded"})
	RecordToolSkip("gitleaks", "tools_gitleaks", ToolStatusSkipped, "no git repository in scope")
	StopCapture()

	data, err := os.ReadFile(filepath.Join(dir, "toolruns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "CANARY_BIG_987654") {
		t.Fatal("canary leaked into toolruns.jsonl")
	}
	var rows []ToolRun
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var tr ToolRun
		if err := json.Unmarshal([]byte(line), &tr); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, tr)
	}
	if len(rows) != 3 {
		t.Fatalf("journal rows = %d, want 3", len(rows))
	}
	if rows[0].Status != ToolStatusDone || rows[0].StdoutSHA256 == "" || rows[0].StdoutArtifact == "" {
		t.Fatalf("nmap row missing status/hash/artifact: %+v", rows[0])
	}
	if !rows[0].Truncated || len(rows[0].StdoutExcerpt) > captureToolCap {
		t.Fatalf("excerpt must be capped with Truncated set: %d bytes", len(rows[0].StdoutExcerpt))
	}
	art, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rows[0].StdoutArtifact)))
	if err != nil {
		t.Fatal(err)
	}
	if len(art) <= captureToolCap {
		t.Fatalf("artifact must hold full stream, got %d bytes", len(art))
	}
	if strings.Contains(string(art), "CANARY_BIG_987654") {
		t.Fatal("canary leaked into artifact")
	}
	if rows[1].Status != ToolStatusTimeout {
		t.Fatalf("dalfox status = %q, want timeout", rows[1].Status)
	}
	if rows[2].Status != ToolStatusSkipped || rows[2].Reason == "" {
		t.Fatalf("gitleaks skip row wrong: %+v", rows[2])
	}
	if v, err := VerifyJSONLChain(filepath.Join(dir, "toolruns.jsonl")); err != nil || !v.OK || v.Chained != 3 {
		t.Fatalf("hash chain broken: %+v %v", v, err)
	}
}
