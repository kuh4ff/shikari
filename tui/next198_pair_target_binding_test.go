package tui

// NEXT198: pair target-binding frame 23/24 + notifications
// (NEXT190 named-baki). laneAPairReady target match nahi
// dekhta; frame 22/27 binding jodte hain, par frame 23
// dusre-target/unbound live role ko [OK] kehta tha, frame
// 24 dono-live par [OK] chahe pair dusre target ka ho, aur
// notifications pairReady ok hote hi chup thi (jhootha
// all-clear). Sach contract (frame 27 jaisa): dusra target
// BLOCKED named, unbound DEGRADED, dono live + same target
// OK, captured-not-live DEGRADED.

import (
	"strings"
	"testing"
)

func next198Data(target string, rows []sessionRow) Lane2Data {
	return Lane2Data{Target: target, Sessions: rows}
}

func next198Pair(aTarget, bTarget, aLive, bLive string) []sessionRow {
	return []sessionRow{
		{Role: "test-a", Target: aTarget, Cookies: 2, Names: "sid", Live: aLive},
		{Role: "test-b", Target: bTarget, Cookies: 1, Names: "sid", Live: bLive},
	}
}

func TestNext198Frame23RoleTargetBinding(t *testing.T) {
	// Dusre target ka live role yahan OK nahi.
	st := LaneAState(next198Data("example.com",
		next198Pair("other.example", "other.example", "live", "live")), 23, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	if strings.Contains(joined, "[OK]") ||
		!strings.Contains(joined, "[BLOCKED] test-a - stored for other.example, not captured for example.com") ||
		!strings.Contains(joined, "[BLOCKED] test-b - stored for other.example, not captured for example.com") {
		t.Errorf("frame23 dusre target ka pair BLOCKED named nahi: %q", st.Rows)
	}
	// Unbound live role DEGRADED, OK nahi.
	st = LaneAState(next198Data("example.com",
		next198Pair("", "", "live", "live")), 23, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	if strings.Contains(joined, "[OK]") ||
		!strings.Contains(joined, "[DEGRADED] test-a") ||
		!strings.Contains(joined, "target unbound") {
		t.Errorf("frame23 unbound live pair DEGRADED named nahi: %q", st.Rows)
	}
	// Same target + live = OK; same + untested = DEGRADED;
	// expired = BLOCKED.
	st = LaneAState(next198Data("example.com",
		next198Pair("example.com", "example.com", "live", "—")), 23, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "[OK] test-a principal verified live") ||
		!strings.Contains(joined, "[DEGRADED] test-b untested") {
		t.Errorf("frame23 same-target live/untested sach nahi: %q", st.Rows)
	}
	st = LaneAState(next198Data("example.com",
		next198Pair("example.com", "example.com", "expired", "live")), 23, 0, 0, "")
	if !strings.Contains(strings.Join(st.Rows, "\n"), "[BLOCKED] test-a expired") {
		t.Errorf("frame23 expired BLOCKED nahi: %q", st.Rows)
	}
	for _, row := range st.Rows {
		if len([]rune(row)) > 180 {
			t.Errorf("frame23 row 180-char cap se lamba: %q", row)
		}
	}
}

func TestNext198Frame24PairTargetBinding(t *testing.T) {
	for _, c := range []struct {
		name       string
		data       Lane2Data
		wantLabel  string
		wantPhrase string
		wantEnter  bool
	}{
		{"other target both live", next198Data("example.com", next198Pair("other.example", "other.example", "live", "live")), "[BLOCKED] swap matrix readiness", "not captured for example.com", false},
		{"one other target", next198Data("example.com", next198Pair("example.com", "other.example", "live", "live")), "[BLOCKED] swap matrix readiness", "other.example", false},
		{"unbound both live", next198Data("example.com", next198Pair("", "", "live", "live")), "[DEGRADED] swap matrix readiness", "target unbound", true},
		{"same target not live", next198Data("example.com", next198Pair("example.com", "example.com", "—", "—")), "[DEGRADED] swap matrix readiness", "not both live-tested", true},
		{"same target both live", next198Data("example.com", next198Pair("example.com", "example.com", "live", "live")), "[OK] swap matrix readiness", "both live", true},
	} {
		st := LaneAState(c.data, 24, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		if !strings.Contains(joined, c.wantLabel) || !strings.Contains(joined, c.wantPhrase) {
			t.Errorf("%s: %q + %q named nahi: %q", c.name, c.wantLabel, c.wantPhrase, st.Rows)
		}
		for _, row := range st.Rows {
			if !strings.HasPrefix(row, "[") || len([]rune(row)) > 180 {
				t.Errorf("%s: bina-label/lamba row: %q", c.name, row)
			}
		}
		for _, b := range st.Buttons {
			if b.Action == "swap.matrix" && b.Enabled != c.wantEnter {
				t.Errorf("%s: matrix button enabled=%v want %v", c.name, b.Enabled, c.wantEnter)
			}
		}
	}
}

func TestNext198NotificationsPairTargetBinding(t *testing.T) {
	// Dusra target: BLOCKED notification, chup nahi.
	st := LaneAState(next198Data("example.com",
		next198Pair("other.example", "other.example", "live", "live")), 59, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "[BLOCKED] IDOR pair") ||
		!strings.Contains(joined, "other.example") ||
		!strings.Contains(joined, "not captured for example.com") {
		t.Errorf("notifications dusre target par BLOCKED named nahi: %q", st.Rows)
	}
	// Unbound / not-live: DEGRADED notification.
	for _, rows := range [][]sessionRow{
		next198Pair("", "", "live", "live"),
		next198Pair("example.com", "example.com", "—", "—"),
	} {
		st = LaneAState(next198Data("example.com", rows), 59, 0, 0, "")
		if !strings.Contains(strings.Join(st.Rows, "\n"), "[DEGRADED] IDOR pair") {
			t.Errorf("notifications unbound/not-live par DEGRADED named nahi: %q", st.Rows)
		}
	}
	// Dono live + same target: pair notification nahi.
	st = LaneAState(next198Data("example.com",
		next198Pair("example.com", "example.com", "live", "live")), 59, 0, 0, "")
	if strings.Contains(strings.Join(st.Rows, "\n"), "IDOR pair") {
		t.Errorf("notifications live same-target pair par jhoothi row: %q", st.Rows)
	}
}

func TestNext198Def23_24TargetBindingNamed(t *testing.T) {
	for _, num := range []int{23, 24} {
		def, ok := LaneADef(num)
		if !ok {
			t.Fatalf("frame %d def gayab hai", num)
		}
		if !strings.Contains(def.Feed+def.Next+def.MD, "target") ||
			!strings.Contains(def.MD, "another target") {
			t.Errorf("frame %d def me target-binding sach named nahi: %+v", num, def)
		}
	}
}
