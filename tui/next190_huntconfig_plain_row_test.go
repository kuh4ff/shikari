package tui

// NEXT190 TUI audit: frame 27 (hunt-config) ka 1 static plain
// row "payload approve state: per-run typed approve (frame
// 28), esc denies; ..." aadha sach tha. Gate typed-approve
// nahi hai: gate card dialog + CLI prompt dono [1] Allow
// once [2] Allow always for this run [3] Deny [q] Deny+stop
// hain, default focus Deny (bare enter denies), esc = deny
// this operation, q = deny+stop. "Frame 28" approve screen
// code me hai hi nahi. Auto-approve hissa sach tha (explicit
// per-run toggle/flag, audited, never saved, guards
// unchanged). IDOR pair row ok hote hi OK deti thi chahe
// roles untested hon (frame 24 DEGRADED kehta hai) ya dusre
// target ke hon (laneAPairReady target match nahi dekhta).

import (
	"strings"
	"testing"
)

func next190Data(target string, rows []sessionRow, same bool) Lane2Data {
	return Lane2Data{Target: target, Sessions: rows, SameAccount: same}
}

func TestNext190HuntConfigPlainRowBoundToState(t *testing.T) {
	for _, c := range []struct {
		name string
		data Lane2Data
	}{
		{"no target no roles", next190Data("", nil, false)},
		{"target no roles", next190Data("example.com", nil, false)},
		{"pair live", next190Data("example.com", []sessionRow{
			{Role: "test-a", Target: "example.com", Cookies: 2, Names: "sid", Live: "live"},
			{Role: "test-b", Target: "example.com", Cookies: 1, Names: "sid", Live: "live"},
		}, false)},
		{"same account", next190Data("example.com", []sessionRow{
			{Role: "test-a", Target: "example.com", Cookies: 1, Names: "sid", Live: "—"},
			{Role: "test-b", Target: "example.com", Cookies: 1, Names: "sid", Live: "—"},
		}, true)},
	} {
		st := LaneAState(c.data, 27, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		for _, fake := range []string{
			"per-run typed approve (frame 28)",
			"payload approve state:",
		} {
			if strings.Contains(joined, fake) {
				t.Errorf("%s: purana daava %q bacha hai: %q", c.name, fake, st.Rows)
			}
		}
		for _, row := range st.Rows {
			if !strings.HasPrefix(row, "[") {
				t.Errorf("%s: bina-label plain row bacha hai: %q", c.name, row)
			}
			if len([]rune(row)) > 180 {
				t.Errorf("%s: row 180-char cap se lamba: %q", c.name, row)
			}
		}
		for _, want := range []string{
			"gate card",
			"allow once",
			"allow always for this run",
			"default Deny",
			"esc denies",
			"q deny+stop",
			"auto-approve",
			"never saved",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s: sach hissa %q gayab hai: %q", c.name, want, st.Rows)
			}
		}
		btnOK := false
		for _, b := range st.Buttons {
			if b.Key == "n" && b.Action == "new" && b.Enabled &&
				strings.Contains(b.Label, "new hunt") {
				btnOK = true
			}
		}
		if !btnOK {
			t.Errorf("%s: n button new-hunt label ke saath enabled nahi: %+v", c.name, st.Buttons)
		}
	}
}

func TestNext190HuntConfigPairRowTargetAndLiveBound(t *testing.T) {
	// Dusre target ka pair yahan OK nahi ginna.
	st := LaneAState(next190Data("example.com", []sessionRow{
		{Role: "test-a", Target: "other.example", Cookies: 2, Names: "sid", Live: "live"},
		{Role: "test-b", Target: "other.example", Cookies: 1, Names: "sid", Live: "live"},
	}, false), 27, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "[BLOCKED] IDOR pair") ||
		!strings.Contains(joined, "other.example") ||
		!strings.Contains(joined, "not captured for example.com") {
		t.Errorf("dusre target ka pair BLOCKED named nahi: %q", st.Rows)
	}
	// Captured par untested = DEGRADED (frame 24 jaisa),
	// dono live + same target = OK, unbound = DEGRADED.
	st = LaneAState(next190Data("example.com", []sessionRow{
		{Role: "test-a", Target: "example.com", Cookies: 2, Names: "sid", Live: "—"},
		{Role: "test-b", Target: "example.com", Cookies: 1, Names: "sid", Live: "—"},
	}, false), 27, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "[DEGRADED] IDOR pair") ||
		!strings.Contains(joined, "not both live-tested") {
		t.Errorf("untested pair DEGRADED named nahi: %q", st.Rows)
	}
	st = LaneAState(next190Data("example.com", []sessionRow{
		{Role: "test-a", Target: "example.com", Cookies: 2, Names: "sid", Live: "live"},
		{Role: "test-b", Target: "example.com", Cookies: 1, Names: "sid", Live: "live"},
	}, false), 27, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "[OK] IDOR pair") {
		t.Errorf("live same-target pair OK nahi: %q", st.Rows)
	}
	st = LaneAState(next190Data("example.com", []sessionRow{
		{Role: "test-a", Target: "", Cookies: 2, Names: "sid", Live: "live"},
		{Role: "test-b", Target: "", Cookies: 1, Names: "sid", Live: "live"},
	}, false), 27, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "[DEGRADED] IDOR pair") ||
		!strings.Contains(joined, "target unbound") {
		t.Errorf("unbound pair DEGRADED named nahi: %q", st.Rows)
	}
}

func TestNext190HuntConfigDefGuidanceInspectorHonest(t *testing.T) {
	def, ok := LaneADef(27)
	if !ok {
		t.Fatal("frame 27 def gayab hai")
	}
	for _, fake := range []string{
		"review rate/budget/chains, approve payloads per run",
	} {
		if strings.Contains(def.Feed+def.Next+def.MD, fake) {
			t.Errorf("def me purana daava %q bacha hai: %+v", fake, def)
		}
	}
	if !strings.Contains(def.Next, "not read here") ||
		!strings.Contains(def.Next, "gate card") {
		t.Errorf("def Next sach nahi: %q", def.Next)
	}
	if !strings.Contains(def.MD, "never default") ||
		!strings.Contains(def.MD, "approves nothing") ||
		!strings.Contains(def.MD, "another target") {
		t.Errorf("def MD sach nahi: %q", def.MD)
	}
	st := LaneAState(next190Data("example.com", nil, false), 27, 1, 0, "")
	joined := strings.Join(st.Rows, "\n") + "\n" + st.InspectorMD
	if strings.Contains(joined, "per-run typed approve (frame 28)") {
		t.Errorf("guidance/inspector me purana daava bacha hai")
	}
	if !strings.Contains(joined, "never default") {
		t.Errorf("guidance/inspector me never-default note gayab hai")
	}
}
