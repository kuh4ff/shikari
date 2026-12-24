package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/multiflow"
	"shikari/tools"
)

// Lane 4: every seeded approve class has a grant path in
// the wire (exact token), and granting one never grants
// another. payloads still needs its --payloads pair.
func TestMultiflowAllApproveClassesGrantable(t *testing.T) {
	census := tools.CensusSeededFlows()
	if unhonoured := census.UnhonouredApproveClasses(multiflowApproveClasses); len(unhonoured) != 0 {
		t.Fatalf("unhonoured approve classes remain: %v", unhonoured)
	}
	for class := range census.ApproveClasses {
		args := []string{"--approve", class}
		if class == "payloads" {
			args = []string{"--payloads", "--approve", "payloads"}
		}
		granted := multiflowApprovedGates(args, 0)
		if !granted["approve:"+class] {
			t.Fatalf("--approve %s did not grant approve:%s (%v)", class, class, granted)
		}
		if len(granted) != 1 {
			t.Fatalf("--approve %s cross-granted: %v", class, granted)
		}
	}
	if granted := multiflowApprovedGates([]string{"--approve", "payloads"}, 0); granted["approve:payloads"] {
		t.Fatal("bare payloads token granted without --payloads")
	}
	if multiflowSeededFlows != census.Flows {
		t.Fatalf("denominator %d != live census %d", multiflowSeededFlows, census.Flows)
	}
}

func TestEmitMultiflowAccountingRows(t *testing.T) {
	dir := t.TempDir()
	multiflowWL = multiflow.New(multiflow.AllVariants(), multiflow.Options{Observe: true})
	defer func() { multiflowWL = nil }()
	emitMultiflowAccounting(dir, "hunt-start", "observe",
		[]multiflow.Signal{{Kind: "scope.root", Target: "example.com"}},
		nil, 0, false)
	data, err := os.ReadFile(filepath.Join(dir, "multiflow-accounting.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Count(strings.TrimSpace(string(data)), "\n") + 1
	if lines != tools.CensusSeededFlows().Flows {
		t.Fatalf("accounting rows = %d, want one per distinct seeded flow", lines)
	}
	if strings.Contains(string(data), `"executed":true`) {
		t.Fatal("accounting claimed executed with no job records")
	}
	if !strings.Contains(string(data), `"state":"manual"`) ||
		!strings.Contains(string(data), `"state":"not-applicable"`) {
		t.Fatal("manual/not-applicable rows missing from accounting ledger")
	}
}
