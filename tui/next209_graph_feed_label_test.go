package tui

// NEXT209: frame 34/36/40 graph feed presence hi [OK]
// "feed live" tha (pill + hub row + live count), jabki
// BuildGraphFlowInput run dir hote hi hamesha non-empty
// lines deta hai — artifact absent par bhi [BLOCKED]
// header (no coverage.json, no funnel.json, chains.json
// not found, session:pair blocked) aur chain ready=0 par
// [DEGRADED] header. laneAFeedPresent sirf len(lines)>0
// dekhta tha — line presence capability nahi hai.

import (
	"strings"
	"testing"
)

func next209AssertDegraded(t *testing.T, data Lane2Data, num int, want string) {
	t.Helper()
	st := LaneAState(data, num, 0, 0, "")
	pills := strings.Join(st.Pills, " ")
	if strings.Contains(pills, "feed live") ||
		!strings.Contains(pills, "feed degraded") {
		t.Errorf("frame %d pill sach nahi: %q", num, st.Pills)
	}
	hub := LaneAState(data, 0, 0, 0, "")
	def, _ := LaneADef(num)
	found := false
	for _, row := range hub.Rows {
		if strings.Contains(row, def.Title) {
			found = true
			if !strings.HasPrefix(row, "[DEGRADED]") ||
				!strings.Contains(row, want) ||
				strings.Contains(row, "feed live") {
				t.Errorf("frame %d hub row sach nahi: %q", num, row)
			}
			if len([]rune(row)) > 180 {
				t.Errorf("frame %d hub row lamba: %q", num, row)
			}
		}
	}
	if !found {
		t.Errorf("frame %d hub row gayab: %q", num, hub.Rows)
	}
}

func TestNext209GraphFeedsDegradedNamed(t *testing.T) {
	// Asal production lines: khali run dir (koi artifact
	// nahi) par bhi teeno graph feeds non-empty hain.
	data := Lane2Data{Graph: BuildGraphFlowInput(t.TempDir(), 1)}
	if len(data.Graph.ChainLines) == 0 ||
		len(data.Graph.CoverageLines) == 0 ||
		len(data.Graph.FunnelLines) == 0 {
		t.Fatalf("khali run dir par graph lines khali: %+v", data.Graph)
	}
	// 34: session:pair BLOCKED pehle named.
	next209AssertDegraded(t, data, 34, "session:pair chains blocked")
	// 36: no coverage.json BLOCKED pehle named.
	next209AssertDegraded(t, data, 36, "no coverage.json in run dir")
	// 40: no funnel.json BLOCKED pehle named.
	next209AssertDegraded(t, data, 40, "no funnel.json/assets.json")

	// DEGRADED header (BLOCKED nahi) bhi live nahi:
	// chain ready=0, funnel dead-end, coverage family gap.
	next209AssertDegraded(t, Lane2Data{Graph: GraphFlowInput{
		ChainLines: []string{"[DEGRADED] chain graph: 0 chains ready (no blocked precondition), 2 blocked"},
	}}, 34, "0 chains ready")
	next209AssertDegraded(t, Lane2Data{Graph: GraphFlowInput{
		FunnelLines: []string{
			"[DEGRADED] tool funnel (funnel.json): 3 tools, 1 dead-end, orphan 0/10 parsed",
			"[feeds hunt] subfinder in=10 parsed=10 WARN dead-end",
		},
	}}, 40, "1 dead-end")
	next209AssertDegraded(t, Lane2Data{Graph: GraphFlowInput{
		CoverageLines: []string{
			"[OK] coverage: 10 endpoints found (10 rows incl 0 static), 10 tested",
			"[DEGRADED] recon: 2/10 hunters done, 0 skipped, 0 running (distinct, events.jsonl)",
		},
	}}, 36, "recon: 2/10 hunters done")

	// Sach me OK lines par feed live rehta hai; khali
	// lines (no run) BLOCKED rehta hai, degraded nahi.
	ok := LaneAState(Lane2Data{Graph: GraphFlowInput{
		ChainLines:    []string{"[OK] chain graph: 1 chains ready"},
		CoverageLines: []string{"[OK] coverage: 10 endpoints found, 10 tested"},
		FunnelLines:   []string{"[OK] tool funnel (funnel.json): 3 tools, 0 dead-end"},
	}}, 34, 0, 0, "")
	if !strings.Contains(strings.Join(ok.Pills, " "), "feed live") {
		t.Errorf("OK chain pill live nahi: %q", ok.Pills)
	}
	empty := LaneAState(Lane2Data{}, 36, 0, 0, "")
	if !strings.Contains(strings.Join(empty.Pills, " "), "BLOCKED feed") {
		t.Errorf("khali coverage pill BLOCKED nahi: %q", empty.Pills)
	}
	hub := LaneAState(Lane2Data{}, 0, 0, 0, "")
	for _, row := range hub.Rows {
		if strings.Contains(row, "Coverage map") &&
			!strings.Contains(row, "feed BLOCKED") {
			t.Errorf("khali coverage hub row BLOCKED nahi: %q", row)
		}
	}
}

func TestNext209FrameDefsNameDegradedGraph(t *testing.T) {
	for _, num := range []int{34, 36, 40} {
		def, ok := LaneADef(num)
		if !ok {
			t.Fatalf("frame %d def gayab", num)
		}
		all := def.Feed + " " + def.BlockedWhen + " " + def.Next + " " + def.MD
		if !strings.Contains(all, "DEGRADED") {
			t.Errorf("def %d me graph DEGRADED named nahi: %q", num, all)
		}
	}
}
