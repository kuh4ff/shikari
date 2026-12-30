package tui

// NEXT168 TUI audit: multi-target rows rendered [OK] for every
// state — a blocked tab showed green. Label now binds to state
// (and budget), header is the worst row label, counts still
// never merge.

import (
	"strings"
	"testing"
)

func TestNext168TargetTabLabelBindsToState(t *testing.T) {
	cases := []struct {
		row  TargetTabRow
		want HonestLabel
	}{
		{TargetTabRow{State: "running", BudgetUsed: 40, BudgetCap: 100}, LabelOK},
		{TargetTabRow{State: "idle"}, LabelOK},
		{TargetTabRow{State: "done", BudgetUsed: 100, BudgetCap: 100}, LabelOK},
		{TargetTabRow{State: "blocked"}, LabelBlocked},
		{TargetTabRow{State: "paused"}, LabelDegraded},
		{TargetTabRow{State: "closed"}, LabelDegraded},
		{TargetTabRow{State: "stored"}, LabelDegraded},
		{TargetTabRow{State: ""}, LabelDegraded},
		{TargetTabRow{State: "weird-future-state"}, LabelDegraded},
		// Budget past cap degrades even a running tab; blocked
		// stays BLOCKED even with budget also past cap.
		{TargetTabRow{State: "running", BudgetUsed: 101, BudgetCap: 100}, LabelDegraded},
		{TargetTabRow{State: "blocked", BudgetUsed: 101, BudgetCap: 100}, LabelBlocked},
		// Uncapped budget never degrades on spend alone.
		{TargetTabRow{State: "running", BudgetUsed: 9999, BudgetCap: 0}, LabelOK},
	}
	for _, c := range cases {
		lbl, why := targetTabLabel(c.row)
		if lbl != c.want {
			t.Fatalf("state %q budget %d/%d: label %s want %s",
				c.row.State, c.row.BudgetUsed, c.row.BudgetCap, lbl, c.want)
		}
		if lbl != LabelOK && why == "" {
			t.Fatalf("state %q: %s label without named reason", c.row.State, lbl)
		}
	}
}

func TestNext168MultiTargetBlockedTabNotGreen(t *testing.T) {
	in := MultiTargetInput{Source: "open tabs", Rows: []TargetTabRow{
		{TabID: "tab-a", Target: "a.example.test", State: "running",
			Candidates: 3, Confirmed: 1, Exchanges: 40, BudgetUsed: 40, BudgetCap: 100},
		{TabID: "tab-b", Target: "b.example.test", State: "blocked",
			Candidates: 5, Confirmed: 2, Exchanges: 9},
	}}
	st := MultiTargetState(in, 0)
	joined := strings.Join(st.Rows, "\n")
	// Header is worst-of: BLOCKED, never blanket OK.
	if !strings.HasPrefix(st.Rows[0], "[BLOCKED] 2 target tab(s)") {
		t.Fatalf("header not worst-of BLOCKED:\n%s", joined)
	}
	if !strings.Contains(joined, "[OK] a.example.test (running)") {
		t.Fatalf("running row lost its OK:\n%s", joined)
	}
	if !strings.Contains(joined, "[BLOCKED] b.example.test (blocked)") ||
		!strings.Contains(joined, "tab blocked") {
		t.Fatalf("blocked row not BLOCKED with reason:\n%s", joined)
	}
	if strings.Contains(joined, "[OK] b.example.test") {
		t.Fatalf("blocked tab still renders green:\n%s", joined)
	}
	// Counts still per-target, never merged.
	for _, banned := range []string{"candidates 8", "confirmed 3", "exchanges 49"} {
		if strings.Contains(joined, banned) {
			t.Fatalf("merged count %q rendered:\n%s", banned, joined)
		}
	}
}

func TestNext168MultiTargetAllRunningHeaderOK(t *testing.T) {
	in := MultiTargetInput{Source: "open tabs", Rows: []TargetTabRow{
		{TabID: "tab-a", Target: "a.example.test", State: "running"},
		{TabID: "tab-b", Target: "b.example.test", State: "paused"},
	}}
	st := MultiTargetState(in, 0)
	// Paused degrades the header; it must not stay OK.
	if !strings.HasPrefix(st.Rows[0], "[DEGRADED] 2 target tab(s)") {
		t.Fatalf("paused tab did not degrade header:\n%s", strings.Join(st.Rows, "\n"))
	}
	in.Rows[1].State = "done"
	st = MultiTargetState(in, 0)
	if !strings.HasPrefix(st.Rows[0], "[OK] 2 target tab(s)") {
		t.Fatalf("all-healthy header lost OK:\n%s", strings.Join(st.Rows, "\n"))
	}
}
