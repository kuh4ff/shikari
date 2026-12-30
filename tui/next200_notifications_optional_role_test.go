package tui

// NEXT200: notifications (frame 59) me stored optional
// role (test-admin, wahi flaw test-c par bhi) ka named
// row (NEXT199 named agla kaam). laneANotifications sirf
// laneAPairBinding (test-a/test-b) dekhta tha — pair OK +
// baki sab OK ho to "[OK] no blocked gate, session, key
// or book state" all-clear aa sakta tha chahe stored
// test-admin expired/dusre-target/unbound ho. Sach
// contract frame 23 wala order: dusra target BLOCKED
// named, expired BLOCKED, unbound DEGRADED, no-target
// DEGRADED stored-for named, untested DEGRADED;
// same-target+live par row nahi, absent optional par
// row nahi (frame 22 not-captured dikhata hai).

import (
	"strings"
	"testing"
)

func next200AllOK(extra ...sessionRow) Lane2Data {
	on := true
	rows := []sessionRow{
		{Role: "test-a", Target: "example.com", Cookies: 2, Names: "sid", Live: "live"},
		{Role: "test-b", Target: "example.com", Cookies: 1, Names: "sid", Live: "live"},
	}
	// NEXT203: all-OK matlab asal me sab canonical gates
	// recorded PASS + keys counted — pehle helper Gates
	// khaali rakh kar all-clear maangta tha, wahi silent
	// missing-gate jhooth tha.
	var gates []SetupGate
	for _, c := range CanonicalSetupGates {
		gates = append(gates, SetupGate{ID: c.ID, Status: "PASS", Detail: "probe ok"})
	}
	return Lane2Data{
		Target:   "example.com",
		Sessions: append(rows, extra...),
		Gates:    gates,
		Start:    StartInput{KeysSummary: "keys 14/14 ok"},
		Luna:     LunaInput{KeySet: true, ProbeOn: &on},
		Book:     BookInput{Present: true},
		// NEXT204: setup complete + recorded time bhi asal
		// all-OK ka hissa hai (incomplete silent tha).
		LaneA: LaneAData{SetupPresent: true, SetupComplete: true,
			SetupUpdated: "2026-12-30T10:00:00Z", SessionsStored: 1},
	}
}

func TestNext200NotificationsStoredTestAdminNamed(t *testing.T) {
	for _, c := range []struct {
		name       string
		admin      sessionRow
		wantPhrase string
	}{
		{"other target live",
			sessionRow{Role: "test-admin", Target: "other.example", Cookies: 1, Names: "sid", Live: "live"},
			"[BLOCKED] test-admin - stored for other.example, not captured for example.com"},
		{"same target expired",
			sessionRow{Role: "test-admin", Target: "example.com", Cookies: 1, Names: "sid", Live: "expired"},
			"[BLOCKED] test-admin expired"},
		{"unbound live",
			sessionRow{Role: "test-admin", Target: "", Cookies: 1, Names: "sid", Live: "live"},
			"[DEGRADED] test-admin - target unbound"},
		{"same target untested",
			sessionRow{Role: "test-admin", Target: "example.com", Cookies: 1, Names: "sid", Live: "—"},
			"[DEGRADED] test-admin untested"},
	} {
		st := LaneAState(next200AllOK(c.admin), 59, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		if !strings.Contains(joined, c.wantPhrase) {
			t.Errorf("%s: frame59 par %q named nahi: %q", c.name, c.wantPhrase, st.Rows)
		}
		if strings.Contains(joined, "no blocked gate") {
			t.Errorf("%s: jhootha all-clear bhi dikha: %q", c.name, st.Rows)
		}
		for _, row := range st.Rows {
			if !strings.HasPrefix(row, "[") || len([]rune(row)) > 180 {
				t.Errorf("%s: bina-label/lamba row: %q", c.name, row)
			}
		}
	}
	// Wahi flaw test-c par: expired stored test-c named.
	st := LaneAState(next200AllOK(sessionRow{
		Role: "test-c", Target: "example.com", Cookies: 1, Names: "sid", Live: "expired",
	}), 59, 0, 0, "")
	if !strings.Contains(strings.Join(st.Rows, "\n"), "[BLOCKED] test-c expired") {
		t.Errorf("expired stored test-c frame59 par named nahi: %q", st.Rows)
	}
	// No target chosen: stored-for named, all-clear nahi.
	data := next200AllOK(sessionRow{
		Role: "test-admin", Target: "example.com", Cookies: 1, Names: "sid", Live: "live",
	})
	data.Target = ""
	st = LaneAState(data, 59, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "[DEGRADED] test-admin - stored for example.com, no target chosen") {
		t.Errorf("no-target par test-admin DEGRADED named nahi: %q", st.Rows)
	}
}

func TestNext200NotificationsOptionalOKStaysQuiet(t *testing.T) {
	// Same-target+live test-admin: row nahi, all-clear sach.
	st := LaneAState(next200AllOK(sessionRow{
		Role: "test-admin", Target: "example.com", Cookies: 1, Names: "sid", Live: "live",
	}), 59, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	if strings.Contains(joined, "test-admin") ||
		!strings.Contains(joined, "[OK] no blocked gate") {
		t.Errorf("live same-target test-admin par jhoothi row/all-clear gayab: %q", st.Rows)
	}
	// Absent optional roles: row nahi (optional hai).
	st = LaneAState(next200AllOK(), 59, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	if strings.Contains(joined, "test-admin") || strings.Contains(joined, "test-c") ||
		!strings.Contains(joined, "[OK] no blocked gate") {
		t.Errorf("absent optional par jhoothi row/all-clear gayab: %q", st.Rows)
	}
}

func TestNext200Frame59DefNamesOptionalRoles(t *testing.T) {
	def, ok := LaneADef(59)
	if !ok {
		t.Fatal("frame 59 def gayab")
	}
	all := def.Feed + " " + def.BlockedWhen + " " + def.Next + " " + def.MD
	if !strings.Contains(all, "test-admin") || !strings.Contains(all, "test-c") {
		t.Errorf("def 59 me test-c/test-admin named nahi: %q", all)
	}
}
