package orchestrate

// Runner-tee integration (lane F, 17 Dec 2026): runTool must
// record exactly one redacted toolruns.jsonl line per executed
// subprocess, and a missing tool must record NOTHING (it never
// ran -- the book must not invent a run for it).

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
)

func TestRunnerTeeRecordsExecutedToolRedacted(t *testing.T) {
	dir := t.TempDir()
	if err := core.StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer core.StopCapture()
	r := &runnerEnv{toolTimeout: 30 * time.Second}
	// httpx is a catalog tool; "version" + a canary header arg is
	// harmless whether the real binary resolves or not. Exit
	// status does not matter -- the tee must record the attempt
	// that actually executed, with the canary redacted.
	_, err := r.runTool(context.Background(), "httpx", "", "version", "-H", "Cookie: CANARY_COOKIE_9f3a")
	if errors.Is(err, ErrToolNotFound) {
		t.Skipf("httpx does not resolve on this machine: %v", err)
	}
	data, rerr := os.ReadFile(filepath.Join(dir, "toolruns.jsonl"))
	if rerr != nil {
		t.Fatal(rerr)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 || lines[0] == "" {
		t.Fatalf("want exactly 1 tee line, got %q", string(data))
	}
	if strings.Contains(string(data), "CANARY_COOKIE_9f3a") {
		t.Fatal("canary leaked into toolruns.jsonl")
	}
	var tr core.ToolRun
	if err := json.Unmarshal([]byte(lines[0]), &tr); err != nil {
		t.Fatal(err)
	}
	if tr.Tool != "httpx" || tr.ID != "tool-000001" || len(tr.Argv) == 0 {
		t.Fatalf("tee record wrong: %+v", tr)
	}
}

func TestRunnerTeeMissingToolRecordsNothing(t *testing.T) {
	dir := t.TempDir()
	if err := core.StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer core.StopCapture()
	r := &runnerEnv{toolTimeout: 30 * time.Second}
	_, err := r.runTool(context.Background(), "definitely-not-a-tool-xyz", "", "--version")
	if !errors.Is(err, ErrToolNotFound) {
		t.Fatalf("want ErrToolNotFound, got %v", err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "toolruns.jsonl"))
	if strings.TrimSpace(string(data)) != "" {
		t.Fatalf("missing tool must not be tee-recorded as ran: %q", string(data))
	}
}
