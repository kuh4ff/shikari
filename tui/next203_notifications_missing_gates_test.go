package tui

// NEXT203: notifications (frame 59) me missing canonical
// setup gates ka named row. laneANotifications sirf
// data.Gates (present gates) loop karta tha —
// LoadSetupGates recorded steps hi deta hai, to sirf
// chrome PASS recorded ho to ca/oast/tools missing hote
// hue bhi koi row nahi aur baki sab OK par "[OK] no
// blocked gate..." all-clear aa sakta tha.
// CanonicalSetupGates contract: absent gate
// PENDING/DEGRADED, kabhi invented PASS nahi; frame 03
// har missing gate named karta hai. WSL linux par
// not-needed hai (SetupGatesState), wahan jhoothi row
// nahi; setup bilkul unchecked par ek hi row.

import (
	"runtime"
	"strings"
	"testing"
)

func next203AllOK(gates []SetupGate) Lane2Data {
	on := true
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
		// NEXT204: all-OK matlab setup asal me complete +
		// recorded time bhi — pehle helper complete=false
		// par all-clear maangta tha, wahi silent
		// incomplete-setup jhooth tha.
		LaneA: LaneAData{SetupPresent: true, SetupComplete: true,
			SetupUpdated: "2026-12-30T10:00:00Z", SessionsStored: 1},
	}
}

func next203PassGate(id string) SetupGate {
	return SetupGate{ID: id, Status: "PASS", Detail: "probe ok"}
}

func TestNext203NotificationsMissingGatesNamed(t *testing.T) {
	// Sirf chrome recorded PASS; baki missing named, all-clear nahi.
	st := LaneAState(next203AllOK([]SetupGate{next203PassGate("chrome")}), 59, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	for _, id := range []string{"ca", "oast", "tools"} {
		if !strings.Contains(joined, "[DEGRADED] setup "+id+" - not recorded") {
			t.Errorf("missing gate %s frame59 par named nahi: %q", id, st.Rows)
		}
	}
	if runtime.GOOS == "windows" {
		if !strings.Contains(joined, "[DEGRADED] setup wsl - not recorded") {
			t.Errorf("windows par missing wsl named nahi: %q", st.Rows)
		}
	} else if strings.Contains(joined, "setup wsl") {
		t.Errorf("linux par wsl not-needed hai, jhoothi row aayi: %q", st.Rows)
	}
	if strings.Contains(joined, "no blocked gate") {
		t.Errorf("missing gates par jhootha all-clear: %q", st.Rows)
	}
	for _, row := range st.Rows {
		if !strings.HasPrefix(row, "[") || len([]rune(row)) > 180 {
			t.Errorf("bina-label/lamba row: %q", row)
		}
	}
	// Setup file present par ek bhi gate recorded nahi: wahi sach.
	st = LaneAState(next203AllOK(nil), 59, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "[DEGRADED] setup ca - not recorded") ||
		strings.Contains(joined, "no blocked gate") {
		t.Errorf("zero recorded gates par missing named/all-clear sach nahi: %q", st.Rows)
	}
}

func TestNext203NotificationsAllGatesRecordedQuiet(t *testing.T) {
	var gates []SetupGate
	for _, c := range CanonicalSetupGates {
		gates = append(gates, next203PassGate(c.ID))
	}
	st := LaneAState(next203AllOK(gates), 59, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	if strings.Contains(joined, "not recorded") ||
		!strings.Contains(joined, "[OK] no blocked gate") {
		t.Errorf("sab gates PASS par jhoothi row/all-clear gayab: %q", st.Rows)
	}
	// Present non-OK gate waisa hi named (regression guard).
	gates[1] = SetupGate{ID: "ca", Status: "FAIL", Detail: "leaf rejected"}
	st = LaneAState(next203AllOK(gates), 59, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "[BLOCKED] setup ca - leaf rejected") {
		t.Errorf("present FAIL gate named nahi: %q", st.Rows)
	}
	// Setup bilkul unchecked: ek hi setup row, paanch nahi.
	data := next203AllOK(nil)
	data.LaneA.SetupPresent = false
	st = LaneAState(data, 59, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "setup not checked yet") ||
		strings.Contains(joined, "not recorded") {
		t.Errorf("unchecked setup par ek-row sach nahi: %q", st.Rows)
	}
}

func TestNext203Frame59DefNamesMissingGates(t *testing.T) {
	def, ok := LaneADef(59)
	if !ok {
		t.Fatal("frame 59 def gayab")
	}
	all := def.Feed + " " + def.BlockedWhen + " " + def.Next + " " + def.MD
	if !strings.Contains(all, "not recorded") {
		t.Errorf("def 59 me missing gates named nahi: %q", all)
	}
}
