package tui

// NEXT208: frame 13/56/58/59 static/derived registry
// presence hi [OK] "feed live" tha (pill + hub row + live
// count), jabki andar ki rows hamesha sach kehti hain:
// 13 prefs not read + theme unknown DEGRADED, 56
// findings/hunters/book search nahi (destinations/commands
// only), 58 macro record/replay registry me nahi + mouse
// OFF BLOCKED, 59 toast preview/prefs nahi + derived
// BLOCKED notifications. laneAFeedPresent inhe bina shart
// present deta tha — registry presence capability nahi hai.

import (
	"strings"
	"testing"
)

func next208AssertDegraded(t *testing.T, data Lane2Data, num int, want string) {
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

func TestNext208StaticDerivedFeedsDegradedNamed(t *testing.T) {
	// 13: theme unknown pehle named; known theme par bhi
	// prefs not read — kabhi OK/live nahi.
	next208AssertDegraded(t, Lane2Data{}, 13, "active theme: unknown")
	next208AssertDegraded(t,
		Lane2Data{LaneA: LaneAData{Theme: "dark"}}, 13,
		"prefs not read in shell")
	// 56: destinations/commands only, content search nahi.
	next208AssertDegraded(t, Lane2Data{}, 56,
		"destinations and commands only")
	// 58: mouse OFF pehle named; mouse on par bhi macro
	// registry me nahi.
	next208AssertDegraded(t, Lane2Data{MouseOff: true}, 58,
		"mouse is OFF")
	next208AssertDegraded(t, Lane2Data{}, 58,
		"macro record/replay not in keymap registry")
	// 59: derived BLOCKED notification pehle named (khali
	// snapshot me pehla BLOCKED IDOR pair hai).
	next208AssertDegraded(t, Lane2Data{}, 59,
		"blocked notification: IDOR pair")
}

func TestNext208FrameDefsNameDegradedStatic(t *testing.T) {
	for _, num := range []int{13, 56, 58, 59} {
		def, ok := LaneADef(num)
		if !ok {
			t.Fatalf("frame %d def gayab", num)
		}
		all := def.Feed + " " + def.BlockedWhen + " " + def.Next + " " + def.MD
		if !strings.Contains(all, "DEGRADED") {
			t.Errorf("def %d me static DEGRADED named nahi: %q", num, all)
		}
	}
}
