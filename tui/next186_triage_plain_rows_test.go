package tui

// NEXT186 TUI audit: frame 50 (triage) ke 2 static plain rows
// aadhe sach the. (1) "unread/mark-read lives on this header
// in live triage; rows here are the honest counts" — unread/
// mark-read state poore src me kahin wired nahi (koi live-
// triage header/state/handler nahi), aur counts tabhi sach
// hain jab clean loaded run ho (loaded na ho to BLOCKED
// unknown, negative counts DEGRADED — NEXT172). (2) "mark
// ready only after two-signal validate + control; needs
// proof / drop FP stay explicit" — mark-ready/needs-proof/
// drop-FP action kahin wired nahi; ekmatra button enter
// host guidance hai jo sirf wahi sentence print karta hai,
// koi state transition nahi, aur loaded na ho to button
// disabled hai phir bhi row bina-shart khada tha. Wahi
// daava def Next/MD me bhi tha ("Severity strip + unread/
// mark-read live here" — strip bhi nahi hai, loaded par
// sirf DEGRADED note hai). Rows ab DEGRADED labelled hain,
// wording asal wired state se bandhi hai.

import (
	"strings"
	"testing"
)

func next186TriageState(sessions int, runID string) ShellState {
	data := Lane2Data{}
	data.LaneA.SessionsStored = sessions
	data.LaneA.RunID = runID
	data.LaneA.Candidates = 5
	data.LaneA.Confirmed = 1
	data.LaneA.Rejected = 2
	data.LaneA.Endpoints = 40
	return LaneAState(data, 50, 0, 0, "")
}

func TestNext186TriagePlainRowsBoundToState(t *testing.T) {
	for _, c := range []struct {
		name     string
		sessions int
		runID    string
		loaded   bool
	}{
		{"clean loaded run", 1, "run-1", true},
		{"no run loaded", 0, "", false},
		{"stored sessions no identity", 3, "", false},
	} {
		st := next186TriageState(c.sessions, c.runID)
		joined := strings.Join(st.Rows, "\n")
		for _, fake := range []string{
			"unread/mark-read lives on this header",
			"rows here are the honest counts",
			"needs proof / drop FP stay explicit",
		} {
			if strings.Contains(joined, fake) {
				t.Errorf("%s: purana daava %q bacha hai: %q", c.name, fake, st.Rows)
			}
		}
		// Koi static plain row nahi: har row labelled hai.
		for _, row := range st.Rows {
			if !strings.HasPrefix(row, "[") {
				t.Errorf("%s: bina-label plain row bacha hai: %q", c.name, row)
			}
			if len([]rune(row)) > 180 {
				t.Errorf("%s: row 180-char cap se lamba: %q", c.name, row)
			}
		}
		// Absent state named hai, DEGRADED labelled.
		for _, want := range []string{
			"[DEGRADED] no unread/mark-read state",
			"[DEGRADED] no mark-ready",
			"guidance only",
			"two-signal validate + control",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s: row me %q named nahi: %q", c.name, want, st.Rows)
			}
		}
		// Enter button asal state se bandha: loaded par enabled
		// guidance, warna disabled; koi mark button nahi.
		foundEnter := false
		for _, b := range st.Buttons {
			if strings.Contains(strings.ToLower(b.Label), "mark") {
				t.Errorf("%s: mark button wired nahi hai: %+v", c.name, b)
			}
			if b.Action == "triage" {
				foundEnter = true
				if b.Enabled != c.loaded {
					t.Errorf("%s: triage guidance button enabled=%v, loaded=%v hona chahiye: %+v", c.name, b.Enabled, c.loaded, b)
				}
			}
		}
		if !foundEnter {
			t.Errorf("%s: triage guidance button missing: %+v", c.name, st.Buttons)
		}
	}
}

func TestNext186TriageGuidanceAndInspectorTruth(t *testing.T) {
	data := Lane2Data{}
	st := LaneAState(data, 50, 0, 0, "")
	g := LaneAState(data, 50, 1, 0, "")
	gjoined := strings.Join(g.Rows, "\n")
	for _, fake := range []string{"then mark ready", "unread/mark-read live here", "Severity strip +"} {
		if strings.Contains(gjoined, fake) {
			t.Errorf("guidance tab par purana daava %q bacha hai: %q", fake, g.Rows)
		}
		if strings.Contains(st.InspectorMD, fake) {
			t.Errorf("inspector MD me purana daava %q bacha hai: %q", fake, st.InspectorMD)
		}
	}
	if !strings.Contains(st.InspectorMD, "no unread/mark-read") {
		t.Errorf("inspector MD absent-state sach named nahi: %q", st.InspectorMD)
	}
	if !strings.Contains(gjoined, "no mark action") {
		t.Errorf("guidance tab next-step me mark-action-absent sach named nahi: %q", g.Rows)
	}
}
