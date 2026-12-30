package tui

// NEXT177 TUI audit: every lane-A screen's tab-1 ("next
// steps") rendered its static registry guidance with a state
// label — "next step" always [OK], "blocked when" always
// [DEGRADED] — regardless of the actual feed state. The
// honest-label contract reserves OK for proof detail, and
// the next-step text is usually the remedial step to run
// precisely while blocked, so binding the label to feed
// state would lie the other way. Guidance now renders as
// plain guidance rows (like the feed-source/refresh/scroll
// rows below them), never green, never a state claim.

import (
	"strings"
	"testing"
)

func TestNext177NextStepRowIsGuidanceNotOK(t *testing.T) {
	// Frame 44 (replay) with no data: feed is BLOCKED, yet
	// the next-step row used to render [OK] green.
	st := LaneAState(Lane2Data{}, 44, 1, 0, "")
	if len(st.Rows) < 2 {
		t.Fatalf("tab-1 rows missing: %q", st.Rows)
	}
	if !strings.Contains(strings.Join(st.Pills, " "), "BLOCKED feed") {
		t.Fatalf("frame 44 empty data should pill BLOCKED feed: %q", st.Pills)
	}
	def, _ := LaneADef(44)
	if strings.HasPrefix(st.Rows[0], "[OK]") {
		t.Errorf("next-step guidance rendered green on blocked feed: %q", st.Rows[0])
	}
	if !strings.Contains(st.Rows[0], "next step (guidance, not a state): "+def.Next) {
		t.Errorf("next-step guidance text not preserved: %q", st.Rows[0])
	}
	if strings.HasPrefix(st.Rows[1], "[DEGRADED]") {
		t.Errorf("blocked-when guidance rendered as current DEGRADED state: %q", st.Rows[1])
	}
	if !strings.Contains(st.Rows[1], "blocked when (guidance, not current state): "+def.BlockedWhen) {
		t.Errorf("blocked-when guidance text not preserved: %q", st.Rows[1])
	}
	// No state label anywhere on the guidance tab.
	for _, row := range st.Rows {
		for _, lbl := range []string{"[OK]", "[DEGRADED]", "[BLOCKED]"} {
			if strings.HasPrefix(row, lbl) {
				t.Errorf("guidance tab row carries state label %s: %q", lbl, row)
			}
		}
	}
}

func TestNext177NextStepGuidanceOnLiveFeedToo(t *testing.T) {
	// Frame 13 (settings) is a static registry: feed present
	// but DEGRADED (NEXT208: prefs not read / theme
	// unproven, never feed live). Guidance stays guidance —
	// [OK] would claim proof the static text does not carry.
	st := LaneAState(Lane2Data{}, 13, 1, 0, "")
	if !strings.Contains(strings.Join(st.Pills, " "), "feed degraded") {
		t.Fatalf("frame 13 should pill feed degraded: %q", st.Pills)
	}
	def, _ := LaneADef(13)
	if len(st.Rows) == 0 || strings.HasPrefix(st.Rows[0], "[OK]") {
		t.Fatalf("next-step guidance rendered green on live feed: %q", st.Rows)
	}
	if !strings.Contains(st.Rows[0], "next step (guidance, not a state): "+def.Next) {
		t.Errorf("next-step guidance text not preserved: %q", st.Rows[0])
	}
}

func TestNext177AllLaneAScreensGuidanceTab(t *testing.T) {
	for _, def := range LaneAScreens() {
		st := LaneAState(Lane2Data{}, def.Num, 1, 0, "")
		if len(st.Rows) < 2 {
			t.Fatalf("frame %d tab-1 rows missing: %q", def.Num, st.Rows)
		}
		if !strings.HasPrefix(st.Rows[0], "next step (guidance, not a state): ") {
			t.Errorf("frame %d next-step row not plain guidance: %q", def.Num, st.Rows[0])
		}
		if !strings.HasPrefix(st.Rows[1], "blocked when (guidance, not current state): ") {
			t.Errorf("frame %d blocked-when row not plain guidance: %q", def.Num, st.Rows[1])
		}
	}
}
