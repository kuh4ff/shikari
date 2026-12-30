package tui

// NEXT192 TUI audit: frame 3 (setup-dash) ka 1 static plain
// row "gate order: Chrome, CA, OAST, keys, Luna, WSL, tools"
// aadha sach tha. Asal wizard order (cmd_setup_wizard.go
// setupStepDefs) target/scope se shuru hota hai aur no-skip
// + report par khatm hota hai; CanonicalSetupGates sirf 5
// hain (chrome/ca/oast/wsl/tools), keys/Luna alag rows hain.
// Enter ek gate fix nahi karta, poora wizard chalata hai
// (cmd_app_shell.go setup.fix, only khaali).

import (
	"strings"
	"testing"
)

func TestNext192SetupDashPlainRowBoundToState(t *testing.T) {
	for _, c := range []struct {
		name string
		data Lane2Data
	}{
		{"empty snapshot", Lane2Data{}},
		{"gates recorded", Lane2Data{Gates: []SetupGate{
			{ID: "chrome", Status: "PASS"},
			{ID: "ca", Status: "FAIL"},
		}}},
	} {
		st := LaneAState(c.data, 3, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		if strings.Contains(joined, "gate order: Chrome, CA, OAST, keys, Luna, WSL, tools") {
			t.Errorf("%s: purana aadha order bacha hai: %q", c.name, st.Rows)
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
			"wizard order: target/scope, Chrome, CA, OAST, keys, Luna (ai), WSL, tools, no-skip, report",
			"rows above show 5 gates + keys/Luna only",
			"enter runs the whole guided setup wizard, not one gate",
			"sessions capture after target choice, never setup",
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

func TestNext192SetupDashDefHonest(t *testing.T) {
	def, ok := LaneADef(3)
	if !ok {
		t.Fatal("frame 3 def gayab hai")
	}
	if strings.Contains(def.Next+def.MD, "Gate order Chrome, CA, OAST, keys, Luna, WSL, tools") {
		t.Errorf("def me purana aadha order bacha hai: %+v", def)
	}
	if !strings.Contains(def.MD, "target/scope") ||
		!strings.Contains(def.MD, "no-skip") ||
		!strings.Contains(def.Next, "whole wizard") {
		t.Errorf("def Next/MD sach nahi: %+v", def)
	}
}
