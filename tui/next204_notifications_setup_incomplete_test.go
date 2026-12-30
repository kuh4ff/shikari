package tui

// NEXT204: notifications (frame 59) me setup incomplete /
// recorded-time-unknown ka named row. laneANotifications
// SetupComplete/SetupUpdated dekhta hi nahi tha —
// setupComplete saare wizard steps (target/keys/luna/
// noskip/report samet) terminal maangta hai, canonical
// gates sirf 5 hain, to 5 gates PASS + baki sab OK par
// complete=false silent tha aur "[OK] no blocked gate..."
// all-clear aa sakta tha. Frame 03 (NEXT170) wahi state
// DEGRADED named karta hai; complete=true par recorded
// time khaali bhi wahi sach hai.

import (
	"strings"
	"testing"
)

func next204AllOK() Lane2Data {
	on := true
	var gates []SetupGate
	for _, c := range CanonicalSetupGates {
		gates = append(gates, SetupGate{ID: c.ID, Status: "PASS", Detail: "probe ok"})
	}
	return Lane2Data{
		Target: "example.com",
		Sessions: []sessionRow{
			{Role: "test-a", Target: "example.com", Cookies: 2, Names: "sid", Live: "live"},
			{Role: "test-b", Target: "example.com", Cookies: 1, Names: "sid", Live: "live"},
		},
		Gates: gates,
		Start: StartInput{KeysSummary: "keys 14/14 ok"},
		Luna:  LunaInput{KeySet: true, ProbeOn: &on},
		Book:  BookInput{Present: true},
		LaneA: LaneAData{SetupPresent: true, SetupComplete: true,
			SetupUpdated: "2026-12-30T10:00:00Z", SessionsStored: 1},
	}
}

func TestNext204NotificationsSetupIncompleteNamed(t *testing.T) {
	// Sab gates PASS par wizard incomplete: named, all-clear nahi.
	data := next204AllOK()
	data.LaneA.SetupComplete = false
	st := LaneAState(data, 59, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "[DEGRADED] setup incomplete") ||
		!strings.Contains(joined, "complete=false") {
		t.Errorf("incomplete setup frame59 par named nahi: %q", st.Rows)
	}
	if strings.Contains(joined, "no blocked gate") {
		t.Errorf("incomplete setup par jhootha all-clear: %q", st.Rows)
	}
	for _, row := range st.Rows {
		if !strings.HasPrefix(row, "[") || len([]rune(row)) > 180 {
			t.Errorf("bina-label/lamba row: %q", row)
		}
	}
	// Complete par recorded time khaali: completion unverified named.
	data = next204AllOK()
	data.LaneA.SetupUpdated = ""
	st = LaneAState(data, 59, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "[DEGRADED] setup") ||
		!strings.Contains(joined, "time unknown") ||
		strings.Contains(joined, "no blocked gate") {
		t.Errorf("time-unknown complete setup named/all-clear sach nahi: %q", st.Rows)
	}
}

func TestNext204NotificationsSetupCompleteQuiet(t *testing.T) {
	// Complete + recorded time: jhoothi row nahi, all-clear sach.
	st := LaneAState(next204AllOK(), 59, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	if strings.Contains(joined, "setup incomplete") ||
		strings.Contains(joined, "time unknown") ||
		!strings.Contains(joined, "[OK] no blocked gate") {
		t.Errorf("complete setup par jhoothi row/all-clear gayab: %q", st.Rows)
	}
	// Setup bilkul unchecked: ek hi setup row waisa hi,
	// incomplete/time-unknown dohari row nahi.
	data := next204AllOK()
	data.LaneA.SetupPresent = false
	data.LaneA.SetupComplete = false
	data.LaneA.SetupUpdated = ""
	data.Gates = nil
	st = LaneAState(data, 59, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "setup not checked yet") ||
		strings.Contains(joined, "setup incomplete") ||
		strings.Contains(joined, "time unknown") {
		t.Errorf("unchecked setup par ek-row sach nahi: %q", st.Rows)
	}
}

func TestNext204Frame59DefNamesIncompleteSetup(t *testing.T) {
	def, ok := LaneADef(59)
	if !ok {
		t.Fatal("frame 59 def gayab")
	}
	all := def.Feed + " " + def.BlockedWhen + " " + def.Next + " " + def.MD
	if !strings.Contains(all, "incomplete") {
		t.Errorf("def 59 me incomplete setup named nahi: %q", all)
	}
}
