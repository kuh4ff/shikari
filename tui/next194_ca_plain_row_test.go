package tui

// NEXT194 TUI audit: frame 6 (setup-ca) ke 2 static plain
// rows asal handler se jhooth bol rahe the. "typed INSTALL
// in capitals" galat hai: confirmTypedWord (cmd_ca.go)
// install/yes/y any-case leta hai, --confirm typed bypass
// karta hai, wizard Yes/--ca-install bhi consent hai.
// "re-test proves a MITM leaf in your browser" bhi galat:
// probe sirf opts.probe par, proxyMITMTest local-only hai
// (CA leaf CA-only pool se verify, browser nahi; OOS
// CONNECT raw tunnel). Enter setup.fix poora wizard hai.

import (
	"strings"
	"testing"
)

func TestNext194CAPlainRowsBoundToState(t *testing.T) {
	for _, c := range []struct {
		name string
		data Lane2Data
	}{
		{"empty snapshot", Lane2Data{}},
		{"ca recorded", Lane2Data{Gates: []SetupGate{
			{ID: "ca", Status: "PASS"},
		}}},
	} {
		st := LaneAState(c.data, 6, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		for _, old := range []string{
			"trust install needs typed INSTALL in capitals",
			"re-test proves a MITM leaf in your browser",
		} {
			if strings.Contains(joined, old) {
				t.Errorf("%s: purana jhooth row bacha hai: %q", c.name, st.Rows)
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
			"confirm: type install/yes/y (any case) or --confirm; wizard Yes/--ca-install is consent; user trust store only",
			"probe only (--probe): local MITM test, no browser/no network - leaf verifies vs CA-only pool, OOS CONNECT raw tunnel",
			"skip: browser rejects in-scope HTTPS MITM leafs; proxy-recorded browsing degraded, auth capture unaffected",
			"undo `shikari ca remove`; enter = whole wizard, not CA only",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s: sach hissa %q gayab hai: %q", c.name, want, st.Rows)
			}
		}
		btnOK := false
		for _, b := range st.Buttons {
			if b.Key == "enter" && b.Action == "setup.fix" && b.Enabled {
				btnOK = true
			}
		}
		if !btnOK {
			t.Errorf("%s: enter setup.fix button enabled nahi: %+v", c.name, st.Buttons)
		}
	}
}

func TestNext194CADefHonest(t *testing.T) {
	def, ok := LaneADef(6)
	if !ok {
		t.Fatal("frame 6 def gayab hai")
	}
	if strings.Contains(def.Next+def.MD, "typed INSTALL") ||
		strings.Contains(def.Next, "never click-only") {
		t.Errorf("def me purana jhooth bacha hai: %+v", def)
	}
	if !strings.Contains(def.MD, "any case") ||
		!strings.Contains(def.MD, "no browser") ||
		!strings.Contains(def.Next, "whole wizard") {
		t.Errorf("def Next/MD sach nahi: %+v", def)
	}
}
