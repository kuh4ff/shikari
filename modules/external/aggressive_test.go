// Aggressive-mode tests for the external runners (cred-lane
// Batch 6, DESIGN.md §5 S2): sqlmap level/risk >= 3 is Read/write
// and is refused before any binary runs; nuclei keeps its
// skip contract under aggressive options.
package external

import (
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// runSQLMapOpts refuses level/risk >= 3 without touching the
// sqlmap binary: heavy time-based probes load the database, so
// they are Read/write per the taxonomy and need the Batch 7
// confirmation gate, never the aggressive depth dial.
func TestRunSQLMapOptsRefusesLevel3(t *testing.T) {
	target := sqlmapTarget{url: "http://127.0.0.1/page?id=1", param: "id", kind: "query"}
	for _, tc := range [][2]int{{3, 1}, {1, 3}, {3, 3}, {0, 1}, {2, 0}} {
		if _, _, err := runSQLMapOpts(target, "", tc[0], tc[1], false, nil); err == nil {
			t.Fatalf("runSQLMapOpts level=%d risk=%d must be refused", tc[0], tc[1])
		}
	}
	// Level/risk 2 is allowed by the guard (it stays Read-class);
	// it is not invoked here — that would run a live sqlmap
	// binary in a unit test. The argv is covered by the hunt
	// integration test on the laptop.
}

// ConfirmSQLIWithSQLMapOpts with aggressive options still needs
// the payload gate: without payloads it skips the same way.
func TestConfirmSQLIWithSQLMapOptsNeedsPayloads(t *testing.T) {
	cands := []core.Candidate{{ID: "EV-1", Module: "inj_sqli"}}
	_, skip := ConfirmSQLIWithSQLMapOpts(cands, false, "", core.RunOptions{Aggressive: true}, nil, false)
	if skip == "" {
		t.Fatal("aggressive sqlmap confirm without payloads must skip")
	}
}

// Nuclei under aggressive options keeps the skip contract: an
// empty inventory skips (or the missing binary skips) with no
// error, exactly as the normal path.
func TestRunNucleiOptsSkipContract(t *testing.T) {
	_, skip, err := RunNucleiOpts(discovery.Inventory{}, "", core.RunOptions{Aggressive: true})
	if err != nil {
		t.Fatalf("RunNucleiOpts on an empty inventory must not error: %v", err)
	}
	if skip == "" {
		t.Fatal("RunNucleiOpts on an empty inventory must skip with a reason")
	}
}
