package tui

// NEXT195 TUI audit: frame 7 (setup-oast) ke 2 static plain
// rows asal handler se aadha jhooth bol rahe the. Auto-
// restart sirf previously-configured MANAGED interactsh ka
// hai (cmd_oast_autorestart.go ensureManagedOAST): manual
// --oast-url / never-configured par kuch spawn nahi,
// --oast-stop persist karta hai, SHIKARI_OAST_URL override
// par skipped. First start consent + install ask chahiye
// (setupStepOAST), manual --oast-url route hai. Callback
// test sirf --probe par, PASS sirf observed callback par
// (oastSignal). Enter setup.fix poora wizard hai.

import (
	"strings"
	"testing"
)

func TestNext195OASTPlainRowsBoundToState(t *testing.T) {
	for _, c := range []struct {
		name string
		data Lane2Data
	}{
		{"empty snapshot", Lane2Data{}},
		{"oast recorded", Lane2Data{Gates: []SetupGate{
			{ID: "oast", Status: "PASS"},
		}}},
	} {
		st := LaneAState(c.data, 7, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		for _, old := range []string{
			"OAST auto-restarts and never asks you for a URL; callback test proves the channel",
			"skip consequence: blind findings stay needs-review, SSRF ceiling stays Medium",
		} {
			if strings.Contains(joined, old) {
				t.Errorf("%s: purana plain/jhooth row bacha hai: %q", c.name, st.Rows)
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
			"managed only: auto-restart at tool start if previously configured, not stopped (--oast-stop), no SHIKARI_OAST_URL override",
			"first start needs consent (wizard Yes / --oast-managed; install ask / --oast-install); manual route --oast-url <own-collaborator>",
			"callback test only with --probe: PASS only on observed callback; without probe self-test not run (WARN)",
			"skip: blind findings stay needs-review, SSRF ceiling Medium; enter = whole wizard, not OAST only",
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

func TestNext195OASTDefHonest(t *testing.T) {
	def, ok := LaneADef(7)
	if !ok {
		t.Fatal("frame 7 def gayab hai")
	}
	if strings.Contains(def.Next+def.MD, "never asks for a URL") {
		t.Errorf("def me purana jhooth bacha hai: %+v", def)
	}
	if !strings.Contains(def.MD, "previously configured") ||
		!strings.Contains(def.MD, "--oast-url") ||
		!strings.Contains(def.MD, "observed callback") ||
		!strings.Contains(def.Next, "whole wizard") {
		t.Errorf("def Next/MD sach nahi: %+v", def)
	}
}
