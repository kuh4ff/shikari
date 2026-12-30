package tui

// NEXT187 TUI audit: frame 24 (swap-matrix) ke 2 static plain
// rows aadhe sach the. (1) "distinct-principal hard fail +
// own-objects-only; anon is the unauthenticated control" —
// hard fail capture gate (ValidateCapture) + hunt selector me
// asal hai, own-objects-only + no-session arm hunt engine
// (core/authz/swap.go) me asal hai, LEKIN shell snapshot
// BuildLane2Data SameAccount kabhi set hi nahi karta tha aur
// sessionRow me identity nahi, isliye readiness [OK] dikh
// sakta tha same-account stored pair par bhi, untested pair
// par bhi (frame 23 untested ko DEGRADED kehta hai). (2) "a
// swap result is evidence only with the owner control beside
// it (frame 47 diff)" — owner self-control baseline engine me
// aur frame 47 diff CLI asal hain, lekin frame 24 par koi
// swap result dikhta hi nahi, enter sirf host guidance hai,
// shell kuch run nahi karta; pair rows ke methods bhi aadhe
// the (engine me PATCH bhi, write cells approve-gated).
// Rows ab labelled hain, SameAccount snapshot me asal wire
// hai, label pair ke live state se bandha hai.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func next187SwapData(aLive, bLive string, same bool) Lane2Data {
	// Bound to the snapshot target: since NEXT198 an
	// unbound pair is DEGRADED, never OK, so the both-live
	// OK case must be a same-target pair.
	data := Lane2Data{SameAccount: same, Target: "example.com"}
	if aLive != "" {
		data.Sessions = append(data.Sessions, sessionRow{Role: "test-a", Target: "example.com", Cookies: 1, Names: "session", Live: aLive})
	}
	if bLive != "" {
		data.Sessions = append(data.Sessions, sessionRow{Role: "test-b", Target: "example.com", Cookies: 1, Names: "session", Live: bLive})
	}
	return data
}

func TestNext187SwapMatrixPlainRowsBoundToState(t *testing.T) {
	for _, c := range []struct {
		name       string
		data       Lane2Data
		wantLabel  string
		wantEnter  bool
		wantPhrase string
	}{
		{"no pair", next187SwapData("", "", false), "[BLOCKED] swap matrix readiness", false, "test-a AND test-b"},
		{"untested pair", next187SwapData("—", "—", false), "[DEGRADED] swap matrix readiness", true, "not both live-tested"},
		{"one live one untested", next187SwapData("live", "—", false), "[DEGRADED] swap matrix readiness", true, "not both live-tested"},
		{"both live", next187SwapData("live", "live", false), "[OK] swap matrix readiness", true, "both live"},
		{"same account", next187SwapData("live", "live", true), "[BLOCKED] swap matrix readiness", false, "same account captured twice"},
		{"expired role", next187SwapData("live", "expired", false), "[BLOCKED] swap matrix readiness", false, "expired"},
	} {
		st := LaneAState(c.data, 24, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		for _, fake := range []string{
			"anon is the unauthenticated control",
			"a swap result is evidence only with the owner control beside it (frame 47 diff)",
			"x GET/POST/PUT/DELETE - deterministic, no AI dependence",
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
			c.wantLabel,
			c.wantPhrase,
			"hard fail at capture",
			"no-session control arm",
			"no swap results on this screen",
			"owner self-control baseline",
			"frame 47 diff CLI",
			"GET/POST/PUT/PATCH/DELETE",
			"write cells approve-gated",
			"shell runs nothing",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s: row me %q named nahi: %q", c.name, want, st.Rows)
			}
		}
		foundEnter := false
		for _, b := range st.Buttons {
			if b.Action == "swap.matrix" {
				foundEnter = true
				if b.Enabled != c.wantEnter {
					t.Errorf("%s: matrix guidance button enabled=%v, want %v: %+v", c.name, b.Enabled, c.wantEnter, b)
				}
			}
		}
		if !foundEnter {
			t.Errorf("%s: matrix guidance button missing: %+v", c.name, st.Buttons)
		}
	}
}

func TestNext187SwapMatrixGuidanceAndInspectorTruth(t *testing.T) {
	data := next187SwapData("—", "—", false)
	st := LaneAState(data, 24, 0, 0, "")
	g := LaneAState(data, 24, 1, 0, "")
	gjoined := strings.Join(g.Rows, "\n")
	for _, fake := range []string{
		"then run the deterministic a/b/anon x method matrix",
		"Distinct-principal hard fail + own-objects-only. Guest-vs-guest proves nothing.",
	} {
		if strings.Contains(gjoined, fake) {
			t.Errorf("guidance tab par purana daava %q bacha hai: %q", fake, g.Rows)
		}
		if strings.Contains(st.InspectorMD, fake) {
			t.Errorf("inspector MD me purana daava %q bacha hai: %q", fake, st.InspectorMD)
		}
	}
	if !strings.Contains(gjoined, "guidance only") {
		t.Errorf("guidance tab next-step me guidance-only sach named nahi: %q", g.Rows)
	}
	if !strings.Contains(st.InspectorMD, "DEGRADED") {
		t.Errorf("inspector MD untested-DEGRADED sach named nahi: %q", st.InspectorMD)
	}
}

// Snapshot wiring: BuildLane2Data stored pair par asal
// SameAccount check chalaye — same auth material wala pair
// hard-fail state me aaye, distinct pair na aaye.
func TestNext187BuildLane2DataSameAccountWired(t *testing.T) {
	write := func(t *testing.T, aVal, bVal string) string {
		t.Helper()
		base := t.TempDir()
		dir := filepath.Join(base, "config")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		doc := `{"version":1,"sessions":[` +
			`{"role":"test-a","target":"example.test","cookies":[{"name":"session","value":"` + aVal + `","domain":"example.test"}]},` +
			`{"role":"test-b","target":"example.test","cookies":[{"name":"session","value":"` + bVal + `","domain":"example.test"}]}]}`
		if err := os.WriteFile(filepath.Join(dir, "sessions.json"), []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return base
	}
	if got := BuildLane2Data(write(t, "same-value", "same-value")); !got.SameAccount {
		t.Errorf("same-account stored pair par SameAccount=false, hard fail snapshot me wired nahi: %+v", got.Sessions)
	}
	if got := BuildLane2Data(write(t, "value-a", "value-b")); got.SameAccount {
		t.Errorf("distinct stored pair par SameAccount=true, jhootha hard fail: %+v", got.Sessions)
	}
}
