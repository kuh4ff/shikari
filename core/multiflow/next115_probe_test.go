package multiflow

import (
	"strings"
	"testing"
)

// NEXT115 probe: multiflow nuclei shard argv must be sized by
// the ledger planner (list file, not the whole http/ dir) and
// carry legacy-aligned concurrency + -o partial-output file.
// Before the fix this FAILS: -c 1 -bs 1, no -o, ArgvShape
// points -t at a template DIRECTORY (12,465 yaml at 5/s =
// ~2,260s dispatch into a 300s timeout, NEXT113 hunt-2).
func TestNext115NucleiShardArgvProbe(t *testing.T) {
	argv, err := BuildScanArgv("nuclei.exposure-shard", "127.0.0.1",
		map[string]string{
			"url":         "http://127.0.0.1:8080",
			"template":    "/run/nuclei-shard-exposure.txt",
			"output_file": "/run/nuclei-exposure.jsonl",
		}, 5)
	if err != nil {
		t.Fatalf("BuildScanArgv: %v", err)
	}
	joined := strings.Join(argv, " ")
	for _, want := range []string{"-c 10", "-bs 10", "-o /run/nuclei-exposure.jsonl",
		"-t /run/nuclei-shard-exposure.txt", "-rate-limit 5"} {
		if !strings.Contains(joined, want) {
			t.Errorf("argv missing %q: %s", want, joined)
		}
	}
	for _, v := range ScanVariants() {
		if strings.HasPrefix(v.FlowID, "nuclei.") &&
			v.FlowID != "nuclei.f6-reconfirm-single-template" &&
			strings.Contains(v.ArgvShape, "template-dir") {
			t.Errorf("%s ArgvShape still whole-dir: %s", v.FlowID, v.ArgvShape)
		}
	}
}
