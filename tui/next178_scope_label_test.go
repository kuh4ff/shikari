package tui

// NEXT178 TUI audit: frame 27 (hunt-config) rendered its
// target row [OK] "scope asked first, OOS listed never
// tested" on data.Target != "" alone. A target string is
// not scope proof: BuildLane2Data falls back to the latest
// stored session's target when scope.yaml yields none, so
// the row went green with no scope.yaml at all, and even
// with one it never checked the file. The snapshot does
// carry real scope state — feeds 18/20 hold the
// config/scope.yaml lines BuildLaneAData actually read —
// so the label is now bound to that: OK only when the
// target is recorded in the scope.yaml read this snapshot,
// DEGRADED when scope.yaml was read but does not name the
// target, BLOCKED when no scope.yaml was read.

import (
	"strings"
	"testing"
)

func next178TargetRow(t *testing.T, data Lane2Data) string {
	t.Helper()
	st := LaneAState(data, 27, 0, 0, "")
	if len(st.Rows) == 0 {
		t.Fatalf("frame 27 rows missing")
	}
	return st.Rows[0]
}

func TestNext178TargetWithoutScopeNotOK(t *testing.T) {
	// Stored-session fallback shape: target set, no scope
	// feed in the snapshot.
	row := next178TargetRow(t, Lane2Data{Target: "example.com"})
	if strings.HasPrefix(row, "[OK]") {
		t.Errorf("target row green with no scope.yaml read: %q", row)
	}
	if !strings.HasPrefix(row, "[BLOCKED]") {
		t.Errorf("target row without scope should be BLOCKED: %q", row)
	}
	if strings.Contains(row, "scope asked first") {
		t.Errorf("unproven scope-asked claim kept: %q", row)
	}
	if !strings.Contains(row, "example.com") || !strings.Contains(row, "scope") {
		t.Errorf("row should name target and missing scope: %q", row)
	}
}

func TestNext178TargetInScopeYAMLIsOK(t *testing.T) {
	data := Lane2Data{Target: "example.com"}
	data.LaneA.Feeds = map[int]LaneAFeed{
		18: {Present: true, Source: "config/scope.yaml", Lines: []string{
			"target: example.com",
			"in_scope:",
			"- example.com",
			"out_of_scope:",
			"- admin.example.com",
		}},
	}
	row := next178TargetRow(t, data)
	if !strings.HasPrefix(row, "[OK]") {
		t.Errorf("target recorded in scope.yaml should be OK: %q", row)
	}
	if !strings.Contains(row, "scope.yaml") {
		t.Errorf("OK row should carry its proof detail: %q", row)
	}
}

func TestNext178TargetNotInScopeYAMLIsDegraded(t *testing.T) {
	data := Lane2Data{Target: "other.example.org"}
	data.LaneA.Feeds = map[int]LaneAFeed{
		20: {Present: true, Source: "config/scope.yaml", Lines: []string{
			"in-scope is requested; out-of-scope is listed, never tested; per-stage re-filter enforced in backend",
			"target: example.com",
			"in_scope:",
			"- example.com",
		}},
	}
	row := next178TargetRow(t, data)
	if strings.HasPrefix(row, "[OK]") {
		t.Errorf("target absent from scope.yaml rendered green: %q", row)
	}
	if !strings.HasPrefix(row, "[DEGRADED]") {
		t.Errorf("target not in read scope.yaml should be DEGRADED: %q", row)
	}
	if !strings.Contains(row, "other.example.org") {
		t.Errorf("row should name the unproven target: %q", row)
	}
}

func TestNext178NoTargetStillBlocked(t *testing.T) {
	row := next178TargetRow(t, Lane2Data{})
	if !strings.HasPrefix(row, "[BLOCKED]") {
		t.Errorf("no target should stay BLOCKED: %q", row)
	}
}
