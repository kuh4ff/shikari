package core

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Flow run hook (integration lane): no hook is a strict
// pass-through at both choke points; a lease-phase error denies
// the launch; a journal-phase stamp lands on the toolruns row.
func TestFlowRunHookChokePoints(t *testing.T) {
	SetFlowRunHook(nil)
	ClearFlowExecutionPlan()
	t.Cleanup(func() { SetFlowRunHook(nil); ClearFlowExecutionPlan() })

	// No hook: lease + journal exactly as before.
	if lease, hosts, err := AcquireArgvLease(
		[]string{"nuclei", "-u", "https://lab.example.test"}, "", time.Second); err != nil || lease != nil || hosts != nil {
		t.Fatalf("no-hook lease must pass through: %v %v %v", lease, hosts, err)
	}

	dir := t.TempDir()
	if err := StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	if CaptureDir() != dir {
		t.Fatalf("CaptureDir=%q want %q", CaptureDir(), dir)
	}
	var phases []string
	SetFlowRunHook(func(phase, tool string, argv []string, stdin string, stdout []byte, errStr string) (string, string, error) {
		phases = append(phases, phase+":"+tool)
		switch phase {
		case FlowRunPhaseLease:
			if tool == "dalfox" {
				return "", "", errors.New("flow-routing exec gate: dalfox denied in test")
			}
			return "", "", nil
		case FlowRunPhaseJournal:
			return "nuclei.tech-shard", "selected:test;argv-built:test;parse:parsed;records=1", nil
		}
		return "", "", nil
	})
	if _, _, err := AcquireArgvLease(
		[]string{"dalfox", "url", "https://lab.example.test/?q=1"}, "", time.Second); err == nil ||
		!strings.Contains(err.Error(), "exec gate") {
		t.Fatalf("lease hook error must deny launch, err=%v", err)
	}
	if _, _, err := AcquireArgvLease(
		[]string{"nuclei", "-u", "https://lab.example.test"}, "", time.Second); err != nil {
		t.Fatalf("lease hook allow must pass: %v", err)
	}
	JournalToolRun("nuclei", []string{"nuclei", "-u", "https://lab.example.test"},
		0, 12, []byte("{\"template-id\":\"x\"}\n"), nil, "")
	StopCapture()
	if CaptureDir() != "" {
		t.Fatalf("CaptureDir after stop=%q want empty", CaptureDir())
	}
	data, err := os.ReadFile(filepath.Join(dir, "toolruns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []ToolRun
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var tr ToolRun
		if err := json.Unmarshal([]byte(line), &tr); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, tr)
	}
	if len(rows) != 1 || rows[0].FlowID != "nuclei.tech-shard" ||
		!strings.Contains(rows[0].DecisionReason, "parse:parsed") {
		t.Fatalf("journal hook stamp missing: %+v", rows)
	}
	if v, err := VerifyJSONLChain(filepath.Join(dir, "toolruns.jsonl")); err != nil || !v.OK {
		t.Fatalf("hash chain broken: %+v %v", v, err)
	}
	want := "lease:dalfox,lease:nuclei,journal:nuclei"
	if strings.Join(phases, ",") != want {
		t.Fatalf("hook phases=%v want %s", phases, want)
	}
}
