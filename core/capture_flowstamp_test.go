package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Flow-routing stamps (lane B Phase 2): a queued selected-flow
// stamp is consumed by the tool's next real execution row only.
// Skip rows never consume a stamp, an explicit FlowID always
// wins, and stamps do not leak across capture sessions.
func TestFlowStampConsumedByExecutionRowOnly(t *testing.T) {
	dir := t.TempDir()
	if err := StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	QueueFlowStamps("nuclei", []FlowStamp{
		{FlowID: "nuclei.tech-shard", DecisionReason: "selected:signals=host.live;score=1.000"},
		{FlowID: "nuclei.exposure-shard", DecisionReason: "selected:signals=host.live;score=0.900"},
	})
	// A skip decision for the same tool carries its own explicit
	// flow id and must not consume a selected stamp.
	RecordToolRun(ToolRun{Tool: "nuclei", Module: "tools_nuclei",
		Status: ToolStatusSkipped, Reason: "skipped:approve-required:payloads",
		Argv: []string{"nuclei"}, ExitCode: -1,
		FlowID: "nuclei.dast-fuzz", DecisionReason: "skipped:approve-required:payloads"})
	RecordToolRun(ToolRun{Tool: "nuclei", Module: "tools_nuclei",
		Argv:     []string{"nuclei", "-u", "https://lab.example.test"},
		ExitCode: 0, StdoutExcerpt: "clean"})
	RecordToolRun(ToolRun{Tool: "nuclei", Module: "tools_nuclei",
		Argv:     []string{"nuclei", "-u", "https://lab.example.test"},
		ExitCode: 0, StdoutExcerpt: "clean again"})
	// Queue exhausted: third execution row stays unstamped.
	RecordToolRun(ToolRun{Tool: "nuclei", Module: "tools_nuclei",
		Argv: []string{"nuclei"}, ExitCode: 0, StdoutExcerpt: "third"})
	StopCapture()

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
	if len(rows) != 4 {
		t.Fatalf("rows=%d, want 4", len(rows))
	}
	if rows[0].FlowID != "nuclei.dast-fuzz" {
		t.Fatalf("explicit flow id must win on skip row: %+v", rows[0])
	}
	if rows[1].FlowID != "nuclei.tech-shard" ||
		!strings.HasPrefix(rows[1].DecisionReason, "selected:") {
		t.Fatalf("first execution row must take first stamp: %+v", rows[1])
	}
	if rows[2].FlowID != "nuclei.exposure-shard" {
		t.Fatalf("second execution row must take second stamp: %+v", rows[2])
	}
	if rows[3].FlowID != "" || rows[3].DecisionReason != "" {
		t.Fatalf("exhausted queue must leave row unstamped: %+v", rows[3])
	}
	if v, err := VerifyJSONLChain(filepath.Join(dir, "toolruns.jsonl")); err != nil || !v.OK {
		t.Fatalf("hash chain broken: %+v %v", v, err)
	}

	// Stamps queued in a previous capture session never stamp a
	// later session's rows.
	dir2 := t.TempDir()
	if err := StartCapture(dir2); err != nil {
		t.Fatal(err)
	}
	QueueFlowStamps("dalfox", []FlowStamp{{FlowID: "dalfox.reflected-ranked", DecisionReason: "selected:x"}})
	StopCapture()
	dir3 := t.TempDir()
	if err := StartCapture(dir3); err != nil {
		t.Fatal(err)
	}
	RecordToolRun(ToolRun{Tool: "dalfox", Module: "tools_dalfox",
		Argv: []string{"dalfox"}, ExitCode: 0, StdoutExcerpt: "clean"})
	StopCapture()
	data, err = os.ReadFile(filepath.Join(dir3, "toolruns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "dalfox.reflected-ranked") {
		t.Fatalf("stamp leaked across capture sessions: %s", string(data))
	}
}
