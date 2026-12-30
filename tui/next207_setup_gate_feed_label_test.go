package tui

// NEXT207: frame 3 + 5-9 me setup/gate record presence hi
// [OK] "feed live" tha (pill + hub row + live count), jabki
// andar ki rows khud kehti hain: FAIL gate BLOCKED, WARN /
// SKIP / PENDING / PASS-bina-proof DEGRADED, setup
// incomplete DEGRADED, missing canonical gate BLOCKED
// "not recorded". laneAFeedPresent status dekhta hi nahi
// tha — record presence capability nahi hai.

import (
	"strings"
	"testing"
)

func next207Gate(id, status, detail string) SetupGate {
	return SetupGate{ID: id, Status: status, Detail: detail}
}

func next207AllPassGates() []SetupGate {
	var gates []SetupGate
	for _, c := range CanonicalSetupGates {
		gates = append(gates, next207Gate(c.ID, "PASS", c.ID+" proof detail"))
	}
	return gates
}

func next207AssertDegraded(t *testing.T, data Lane2Data, num int, want string) {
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

func TestNext207SetupGateFeedsDegradedNamed(t *testing.T) {
	// Har gate-detail frame: recorded lekin non-OK gate.
	for _, num := range []int{5, 6, 7, 8, 9} {
		id := laneAGateID(num)
		for _, c := range []struct{ status, detail, want string }{
			{"FAIL", "probe failed", id + " gate FAIL"},
			{"WARN", "probe warning", id + " gate WARN"},
			{"SKIP", "", id + " gate SKIP"},
			{"PENDING", "", id + " gate PENDING"},
			{"PASS", "", id + " gate PASS"},
		} {
			data := Lane2Data{Gates: []SetupGate{next207Gate(id, c.status, c.detail)}}
			next207AssertDegraded(t, data, num, c.want)
		}
	}
	// Setup dashboard: incomplete, complete-bina-time,
	// missing gate, aur non-OK gate — sab DEGRADED named.
	incomplete := Lane2Data{
		Gates: next207AllPassGates(),
		LaneA: LaneAData{SetupPresent: true, SetupComplete: false, SetupUpdated: "2026-12-30T21:00:00+05:30"},
	}
	next207AssertDegraded(t, incomplete, 3, "setup incomplete")
	noTime := Lane2Data{
		Gates: next207AllPassGates(),
		LaneA: LaneAData{SetupPresent: true, SetupComplete: true},
	}
	next207AssertDegraded(t, noTime, 3, "recorded time unknown")
	missing := Lane2Data{
		Gates: next207AllPassGates()[:4],
		LaneA: LaneAData{SetupPresent: true, SetupComplete: true, SetupUpdated: "2026-12-30T21:00:00+05:30"},
	}
	next207AssertDegraded(t, missing, 3, "tools gate not recorded")
	failed := next207AllPassGates()
	failed[0] = next207Gate("chrome", "FAIL", "no chrome binary")
	next207AssertDegraded(t, Lane2Data{
		Gates: failed,
		LaneA: LaneAData{SetupPresent: true, SetupComplete: true, SetupUpdated: "2026-12-30T21:00:00+05:30"},
	}, 3, "chrome gate FAIL")
	// Sirf gates, setup state file hi nahi: presence OK nahi.
	next207AssertDegraded(t, Lane2Data{Gates: next207AllPassGates()},
		3, "setup state not recorded")
}

func TestNext207PassWithProofStaysOK(t *testing.T) {
	// Asal PASS-with-proof gate + complete setup: OK waisa
	// hi, jhoothi DEGRADED nahi.
	data := Lane2Data{
		Gates: next207AllPassGates(),
		LaneA: LaneAData{SetupPresent: true, SetupComplete: true, SetupUpdated: "2026-12-30T21:00:00+05:30"},
	}
	for _, num := range []int{3, 5, 6, 7, 8, 9} {
		st := LaneAState(data, num, 0, 0, "")
		if !strings.Contains(strings.Join(st.Pills, " "), "feed live") {
			t.Errorf("frame %d PASS-with-proof par pill feed live gayab: %q", num, st.Pills)
		}
		hub := LaneAState(data, 0, 0, 0, "")
		def, _ := LaneADef(num)
		for _, row := range hub.Rows {
			if strings.Contains(row, def.Title) &&
				!strings.Contains(row, "[OK]") {
				t.Errorf("frame %d PASS-with-proof par hub row OK nahi: %q", num, row)
			}
		}
	}
	// Gate bilkul absent: BLOCKED pill waisa hi.
	st := LaneAState(Lane2Data{}, 5, 0, 0, "")
	if !strings.Contains(strings.Join(st.Pills, " "), "BLOCKED feed") {
		t.Errorf("absent chrome gate BLOCKED pill nahi: %q", st.Pills)
	}
}

func TestNext207FrameDefsNameDegradedGate(t *testing.T) {
	for _, num := range []int{3, 5, 6, 7, 8, 9} {
		def, ok := LaneADef(num)
		if !ok {
			t.Fatalf("frame %d def gayab", num)
		}
		all := def.Feed + " " + def.BlockedWhen + " " + def.Next + " " + def.MD
		if !strings.Contains(all, "DEGRADED") {
			t.Errorf("def %d me gate DEGRADED named nahi: %q", num, all)
		}
	}
}
