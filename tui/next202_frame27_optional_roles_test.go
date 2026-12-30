package tui

// NEXT202: frame 27 (hunt-config) par stored optional
// role (test-c/test-admin) ka silent state named
// (NEXT201 named agla kaam). Def 27 Feed "target +
// sessions (target-binding checked here)" kehta tha,
// lekin case 27 sirf laneAPairBinding (test-a/test-b)
// dikhata tha. Engine swap arms me test-c deny /
// test-admin allow hai (frame 24), absent par matrix
// narrower — phir bhi hunt-config par pair [OK] ke
// saath expired/dusre-target/unbound/untested/absent
// optional chhupa reh sakta tha. Sach contract frame
// 23/24 wala order + absent DEGRADED narrower +
// same-target+live OK expected deny/allow ke saath.
// Optional role hunt ko block nahi karta: n button
// waisa hi enabled.

import (
	"strings"
	"testing"
)

func next202Pair(extra ...sessionRow) Lane2Data {
	rows := []sessionRow{
		{Role: "test-a", Target: "example.com", Cookies: 2, Names: "sid", Live: "live"},
		{Role: "test-b", Target: "example.com", Cookies: 1, Names: "sid", Live: "live"},
	}
	return Lane2Data{Target: "example.com", Sessions: append(rows, extra...)}
}

func TestNext202Frame27StoredOptionalNamed(t *testing.T) {
	for _, c := range []struct {
		name       string
		role       sessionRow
		wantPhrase string
	}{
		{"admin other target live",
			sessionRow{Role: "test-admin", Target: "other.example", Cookies: 1, Names: "sid", Live: "live"},
			"[BLOCKED] test-admin optional - stored for other.example, not captured for example.com"},
		{"admin same target expired",
			sessionRow{Role: "test-admin", Target: "example.com", Cookies: 1, Names: "sid", Live: "expired"},
			"[BLOCKED] test-admin optional expired"},
		{"admin unbound live",
			sessionRow{Role: "test-admin", Target: "", Cookies: 1, Names: "sid", Live: "live"},
			"[DEGRADED] test-admin optional - target unbound"},
		{"c same target untested",
			sessionRow{Role: "test-c", Target: "example.com", Cookies: 1, Names: "sid", Live: "—"},
			"[DEGRADED] test-c optional untested"},
		{"c other target expired",
			sessionRow{Role: "test-c", Target: "other.example", Cookies: 1, Names: "sid", Live: "expired"},
			"[BLOCKED] test-c optional - stored for other.example, not captured for example.com"},
	} {
		st := LaneAState(next202Pair(c.role), 27, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		if !strings.Contains(joined, c.wantPhrase) {
			t.Errorf("%s: frame27 par %q named nahi: %q", c.name, c.wantPhrase, st.Rows)
		}
		for _, row := range st.Rows {
			if !strings.HasPrefix(row, "[") || len([]rune(row)) > 180 {
				t.Errorf("%s: bina-label/lamba row: %q", c.name, row)
			}
		}
	}
	// No target chosen: stored-for named DEGRADED.
	data := next202Pair(sessionRow{
		Role: "test-admin", Target: "example.com", Cookies: 1, Names: "sid", Live: "live",
	})
	data.Target = ""
	st := LaneAState(data, 27, 0, 0, "")
	if !strings.Contains(strings.Join(st.Rows, "\n"),
		"[DEGRADED] test-admin optional - stored for example.com, no target chosen") {
		t.Errorf("no-target par test-admin optional DEGRADED named nahi: %q", st.Rows)
	}
}

func TestNext202Frame27OptionalScopeHonest(t *testing.T) {
	// Absent optional: narrower named, BLOCKED nahi
	// (hunt a/b pair se chal sakta hai), n enabled.
	st := LaneAState(next202Pair(), 27, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	for _, want := range []string{
		"[DEGRADED] test-c optional absent - swap matrix narrower",
		"[DEGRADED] test-admin optional absent - swap matrix narrower",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("absent optional par %q named nahi: %q", want, st.Rows)
		}
	}
	btnOK := false
	for _, b := range st.Buttons {
		if b.Key == "n" && b.Action == "new" && b.Enabled {
			btnOK = true
		}
	}
	if !btnOK {
		t.Errorf("absent optional par n button band ho gaya: %v", st.Buttons)
	}
	// Same-target+live dono: OK, expected deny (test-c)
	// / allow (test-admin) named, jhootha absent nahi.
	st = LaneAState(next202Pair(
		sessionRow{Role: "test-c", Target: "example.com", Cookies: 1, Names: "sid", Live: "live"},
		sessionRow{Role: "test-admin", Target: "example.com", Cookies: 1, Names: "sid", Live: "live"},
	), 27, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	for _, want := range []string{
		"[OK] test-c optional ready - expected deny",
		"[OK] test-admin optional ready - expected allow",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("live optional par %q named nahi: %q", want, st.Rows)
		}
	}
	if strings.Contains(joined, "optional absent") {
		t.Errorf("live optional par jhootha absent row: %q", st.Rows)
	}
}

func TestNext202Frame27DefNamesOptionalRoles(t *testing.T) {
	def, ok := LaneADef(27)
	if !ok {
		t.Fatal("frame 27 def gayab")
	}
	all := def.Feed + " " + def.BlockedWhen + " " + def.Next + " " + def.MD
	if !strings.Contains(all, "test-admin") || !strings.Contains(all, "test-c") {
		t.Errorf("def 27 me test-c/test-admin named nahi: %q", all)
	}
}
