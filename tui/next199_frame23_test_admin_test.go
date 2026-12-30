package tui

// NEXT199: frame 23 (session health) par test-admin role
// binding ke saath (NEXT198 named agla kaam). Frame 22
// test-a/test-b/test-c/test-admin dikhata hai (NEXT189),
// par frame 23 ka loop sirf test-a/test-b/test-c tha —
// stored test-admin health screen par gayab tha, chahe
// live/expired/dusre-target/unbound ho; sirf test-admin
// stored ho to rows khaali tak ho jati thi. Sach contract
// wahi NEXT198 per-role binding: dusra target BLOCKED
// named, expired BLOCKED, unbound DEGRADED, same+live OK,
// untested DEGRADED. Absent test-admin optional hai —
// frame 22 not-captured dikhata hai, frame 23 stored
// roles ki health hai isliye absent skip (a/b/c jaisa).

import (
	"strings"
	"testing"
)

func next199Admin(target, live string) []sessionRow {
	return []sessionRow{
		{Role: "test-a", Target: "example.com", Cookies: 2, Names: "sid", Live: "live"},
		{Role: "test-b", Target: "example.com", Cookies: 1, Names: "sid", Live: "live"},
		{Role: "test-admin", Target: target, Cookies: 1, Names: "sid", Live: live},
	}
}

func TestNext199Frame23TestAdminBinding(t *testing.T) {
	for _, c := range []struct {
		name       string
		rows       []sessionRow
		wantPhrase string
	}{
		{"same target live", next199Admin("example.com", "live"),
			"[OK] test-admin principal verified live for example.com"},
		{"other target live", next199Admin("other.example", "live"),
			"[BLOCKED] test-admin - stored for other.example, not captured for example.com"},
		{"unbound live", next199Admin("", "live"),
			"[DEGRADED] test-admin - target unbound"},
		{"same target expired", next199Admin("example.com", "expired"),
			"[BLOCKED] test-admin expired"},
		{"same target untested", next199Admin("example.com", "—"),
			"[DEGRADED] test-admin untested"},
	} {
		st := LaneAState(Lane2Data{Target: "example.com", Sessions: c.rows}, 23, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		if !strings.Contains(joined, c.wantPhrase) {
			t.Errorf("%s: frame23 par %q named nahi: %q", c.name, c.wantPhrase, st.Rows)
		}
		for _, row := range st.Rows {
			if !strings.HasPrefix(row, "[") || len([]rune(row)) > 180 {
				t.Errorf("%s: bina-label/lamba row: %q", c.name, row)
			}
		}
	}
	// No target chosen: stored-for named, OK nahi.
	st := LaneAState(Lane2Data{Sessions: next199Admin("example.com", "live")}, 23, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "[DEGRADED] test-admin - stored for example.com, no target chosen") ||
		strings.Contains(joined, "[OK] test-admin") {
		t.Errorf("no-target par test-admin DEGRADED named nahi: %q", st.Rows)
	}
}

func TestNext199Frame23OnlyTestAdminStored(t *testing.T) {
	// Sirf test-admin stored: rows khaali nahi, admin dikhe.
	st := LaneAState(Lane2Data{Target: "example.com", Sessions: []sessionRow{
		{Role: "test-admin", Target: "example.com", Cookies: 1, Names: "sid", Live: "live"},
	}}, 23, 0, 0, "")
	if len(st.Rows) == 0 ||
		!strings.Contains(strings.Join(st.Rows, "\n"), "[OK] test-admin principal verified live for example.com") {
		t.Errorf("sirf test-admin stored par frame23 khaali/gayab: %q", st.Rows)
	}
	// Absent test-admin optional: pair-only par admin row
	// nahi, pair OK waisa hi (frame 22 not-captured dikhata hai).
	st = LaneAState(Lane2Data{Target: "example.com", Sessions: []sessionRow{
		{Role: "test-a", Target: "example.com", Cookies: 2, Names: "sid", Live: "live"},
		{Role: "test-b", Target: "example.com", Cookies: 1, Names: "sid", Live: "live"},
	}}, 23, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	if strings.Contains(joined, "test-admin") ||
		!strings.Contains(joined, "[OK] test-a principal verified live") {
		t.Errorf("absent optional test-admin par jhoothi row/pair toota: %q", st.Rows)
	}
}

func TestNext199Frame23DefNamesTestAdmin(t *testing.T) {
	def, ok := LaneADef(23)
	if !ok {
		t.Fatal("frame 23 def gayab")
	}
	all := def.Feed + " " + def.BlockedWhen + " " + def.Next + " " + def.MD
	if !strings.Contains(all, "test-admin") {
		t.Errorf("def 23 me test-admin named nahi: %q", all)
	}
}
