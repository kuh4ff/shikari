package tui

// NEXT201: frame 24 (swap-matrix) par stored optional
// role (test-c/test-admin) ka silent state named
// (NEXT200 named agla kaam). Engine
// (core/authz/swap.go runSwapMatrix) arms = test-a
// allow, test-b deny, test-c deny (captured ho to),
// test-admin allow (captured ho to), no-session deny —
// lekin frame 24 sirf laneAPairBinding (a/b) + a/b/anon
// pair rows dikhata tha, def me "engine runs a/b/anon"
// likha tha. Stored test-admin/test-c expired/dusre-
// target/unbound/untested ho tab bhi readiness [OK]
// padh sakta tha, absent optional par narrower matrix
// named nahi tha. Sach contract frame 23 wala order +
// absent DEGRADED narrower + same-target+live OK arm
// included expected deny/allow ke saath.

import (
	"strings"
	"testing"
)

func next201Pair(extra ...sessionRow) Lane2Data {
	rows := []sessionRow{
		{Role: "test-a", Target: "example.com", Cookies: 2, Names: "sid", Live: "live"},
		{Role: "test-b", Target: "example.com", Cookies: 1, Names: "sid", Live: "live"},
	}
	return Lane2Data{Target: "example.com", Sessions: append(rows, extra...)}
}

func TestNext201Frame24StoredOptionalArmNamed(t *testing.T) {
	for _, c := range []struct {
		name       string
		role       sessionRow
		wantPhrase string
	}{
		{"admin other target live",
			sessionRow{Role: "test-admin", Target: "other.example", Cookies: 1, Names: "sid", Live: "live"},
			"[BLOCKED] test-admin arm - stored for other.example, not captured for example.com"},
		{"admin same target expired",
			sessionRow{Role: "test-admin", Target: "example.com", Cookies: 1, Names: "sid", Live: "expired"},
			"[BLOCKED] test-admin arm expired"},
		{"admin unbound live",
			sessionRow{Role: "test-admin", Target: "", Cookies: 1, Names: "sid", Live: "live"},
			"[DEGRADED] test-admin arm - target unbound"},
		{"c same target untested",
			sessionRow{Role: "test-c", Target: "example.com", Cookies: 1, Names: "sid", Live: "—"},
			"[DEGRADED] test-c arm untested"},
		{"c other target expired",
			sessionRow{Role: "test-c", Target: "other.example", Cookies: 1, Names: "sid", Live: "expired"},
			"[BLOCKED] test-c arm - stored for other.example, not captured for example.com"},
	} {
		st := LaneAState(next201Pair(c.role), 24, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		if !strings.Contains(joined, c.wantPhrase) {
			t.Errorf("%s: frame24 par %q named nahi: %q", c.name, c.wantPhrase, st.Rows)
		}
		for _, row := range st.Rows {
			if !strings.HasPrefix(row, "[") || len([]rune(row)) > 180 {
				t.Errorf("%s: bina-label/lamba row: %q", c.name, row)
			}
		}
	}
	// No target chosen: stored-for named DEGRADED.
	data := next201Pair(sessionRow{
		Role: "test-admin", Target: "example.com", Cookies: 1, Names: "sid", Live: "live",
	})
	data.Target = ""
	st := LaneAState(data, 24, 0, 0, "")
	if !strings.Contains(strings.Join(st.Rows, "\n"),
		"[DEGRADED] test-admin arm - stored for example.com, no target chosen") {
		t.Errorf("no-target par test-admin arm DEGRADED named nahi: %q", st.Rows)
	}
}

func TestNext201Frame24OptionalArmScopeHonest(t *testing.T) {
	// Absent optional: narrower matrix named, BLOCKED nahi
	// (a/b matrix chal sakta hai).
	st := LaneAState(next201Pair(), 24, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	for _, want := range []string{
		"[DEGRADED] test-c arm absent (optional) - matrix narrower",
		"[DEGRADED] test-admin arm absent (optional) - matrix narrower",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("absent optional par %q named nahi: %q", want, st.Rows)
		}
	}
	// Same-target+live dono: OK arm included, expected
	// deny (test-c) / allow (test-admin) named.
	st = LaneAState(next201Pair(
		sessionRow{Role: "test-c", Target: "example.com", Cookies: 1, Names: "sid", Live: "live"},
		sessionRow{Role: "test-admin", Target: "example.com", Cookies: 1, Names: "sid", Live: "live"},
	), 24, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	for _, want := range []string{
		"[OK] test-c arm included - expected deny",
		"[OK] test-admin arm included - expected allow",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("live optional par %q named nahi: %q", want, st.Rows)
		}
	}
	if strings.Contains(joined, "arm absent") {
		t.Errorf("live optional par jhootha absent row: %q", st.Rows)
	}
}

func TestNext201Frame24DefNamesOptionalArms(t *testing.T) {
	def, ok := LaneADef(24)
	if !ok {
		t.Fatal("frame 24 def gayab")
	}
	all := def.Feed + " " + def.BlockedWhen + " " + def.Next + " " + def.MD
	if !strings.Contains(all, "test-admin") || !strings.Contains(all, "test-c") {
		t.Errorf("def 24 me test-c/test-admin arms named nahi: %q", all)
	}
	if strings.Contains(all, "a/b/anon") {
		t.Errorf("def 24 me purana a/b/anon jhooth bacha: %q", all)
	}
}
