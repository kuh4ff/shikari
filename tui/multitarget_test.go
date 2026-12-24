package tui

// Multi-target tabs canary tests: per-target counts render
// separately and no merged total ever appears; empty input is
// BLOCKED, never a fake empty hunt.

import (
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

func TestMultiTargetStateCountsNeverMerge(t *testing.T) {
	in := MultiTargetInput{Source: "open tabs", Rows: []TargetTabRow{
		{TabID: "tab-a", Target: "a.example.test", State: "running",
			Candidates: 3, Confirmed: 1, Exchanges: 40, BudgetUsed: 40, BudgetCap: 100, Sessions: 2},
		{TabID: "tab-b", Target: "b.example.test", State: "paused",
			Candidates: 5, Confirmed: 2, Exchanges: 9, Sessions: 0},
	}}
	st := MultiTargetState(in, 1)
	joined := strings.Join(st.Rows, "\n")
	if len(st.Tabs) != 2 || st.ActiveTab != 1 || st.Target != "b.example.test" {
		t.Fatalf("tabs=%v active=%d target=%q", st.Tabs, st.ActiveTab, st.Target)
	}
	for _, want := range []string{
		"a.example.test (running) candidates 3 distinct, confirmed 1 distinct",
		"b.example.test (paused) candidates 5 distinct, confirmed 2 distinct",
		"never merged",
		"per-host rate limiter",
		"OAST inbox",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %q in:\n%s", want, joined)
		}
	}
	// The merged sums (8 candidates / 3 confirmed / 49 exchanges)
	// must not appear as a headline anywhere.
	for _, banned := range []string{"candidates 8", "confirmed 3", "exchanges 49", "total"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("merged count %q rendered:\n%s", banned, joined)
		}
	}
}

func TestMultiTargetStateEmptyBlocked(t *testing.T) {
	st := MultiTargetState(MultiTargetInput{}, 0)
	joined := strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, string(LabelBlocked)) {
		t.Fatalf("empty tabs must render BLOCKED:\n%s", joined)
	}
}

func TestTargetRowsFromManagerAndSessions(t *testing.T) {
	m := core.NewTargetManager()
	a, err := core.NewTargetCtx("tab-a",
		&core.Scope{Target: "a.example.test", InScope: []string{"a.example.test"}, RateLimitPerSec: 5},
		filepath.Join(t.TempDir(), "a"), 50)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.AddFinding(core.Candidate{ID: "F1", Title: "bug", URL: "https://a.example.test/x"}); err != nil {
		t.Fatal(err)
	}
	if err := m.Open(a); err != nil {
		t.Fatal(err)
	}
	in := TargetRowsFromManager(m)
	if len(in.Rows) != 1 || in.Rows[0].Confirmed != 1 || in.Rows[0].ScopeHash == "" {
		t.Fatalf("manager rows %+v", in.Rows)
	}
	// Stored sessions: same host twice stays two tabs, unmerged.
	in2 := TargetRowsFromSessions([]SessionEntry{
		{ID: "s1", Target: "a.example.test", Status: "done", Candidates: 2, Confirmed: 1},
		{ID: "s2", Target: "a.example.test", Status: "done", Candidates: 4, Confirmed: 0},
	})
	st := MultiTargetState(in2, 0)
	joined := strings.Join(st.Rows, "\n")
	if len(st.Tabs) != 2 || strings.Contains(joined, "candidates 6") {
		t.Fatalf("same-host sessions merged:\n%s", joined)
	}
}

func TestLane2TargetsScreenWiring(t *testing.T) {
	m := NewLane2Model(Lane2Data{Targets: MultiTargetInput{
		Source: "open tabs",
		Rows: []TargetTabRow{
			{TabID: "tab-a", Target: "a.example.test", State: "running"},
			{TabID: "tab-b", Target: "b.example.test", State: "idle"},
		},
	}})
	m = m.Dispatch("nav.targets")
	if m.Screen != "targets" {
		t.Fatalf("nav.targets landed on %q", m.Screen)
	}
	if st := m.State(); len(st.Tabs) != 2 {
		t.Fatalf("targets state tabs=%v", st.Tabs)
	}
	m = m.Dispatch("targets.tab")
	if m.TargetTab != 1 {
		t.Fatalf("targets.tab -> %d want 1", m.TargetTab)
	}
	m = m.Dispatch("tab:0")
	if m.TargetTab != 0 {
		t.Fatalf("tab:0 on targets -> %d want 0", m.TargetTab)
	}
}
